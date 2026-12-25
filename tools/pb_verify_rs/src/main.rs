//! Independent read-only proofbundle cross-implementation verifier (3.2.0 O8).
//!
//! This binary shares NO canonicalization or parser code with the Python implementation: it uses
//! the Rust `serde_jcs` crate for RFC 8785 (a different implementation than Python's `rfc8785`
//! package), `ed25519-dalek` for Ed25519 (RFC 8032), and `sha2` for SHA-256. Its job is to AGREE
//! with the Python verifier on the pinned conformance corpus and the shared crypto test vectors —
//! cross-implementation agreement, not a re-use of the same code.
//!
//! Subcommands (read-only; nothing is written, no network I/O):
//!   content-root <statement.json>              -> jcs-sha256-v1 content root (hex) of a statement
//!   verify-dsse  <envelope.json> <pubkey_b64>  -> DSSE Ed25519 verify over the exact PAE bytes
//!   merkle-root  <leaf_hex>...                 -> RFC 6962 tree head of the given leaves
//!   strict-parse <file.json>                   -> ok, or reject a duplicate JSON key (parser-differential)
//!   verify-bundle <bundle.json> [flags]        -> native proofbundle bundle exit-code contract
//!   verify-trust-pack-threshold <envelope.json> -> trust-pack/v0.1 root-of-trust THRESHOLD check (Ed25519
//!                                                  leg only; see VERIFIED_SUBCOMMANDS / Finding 11)
//!   verify-scitt-statement-signature <statement.cbor> [<spki_hex>...]
//!                                              -> scitt-ccf/v1 statement signature under relying-party
//!                                                 keys (src/scitt.rs); prints `<status> <valid>`
//!   verify-scitt-transparent-statement <statement.cbor> <canonical_root_hex> [<rp_trust.json>]
//!                                              -> scitt-ccf/v1 Transparent Statement against a target's
//!                                                 root (src/scitt_transparent.rs); prints the result as JSON
//!   verify-scitt-consistency-receipt <receipt.cbor> <older_root_hex> <older_issuer> [<rp_trust.json>]
//!                                              -> scitt-ccf/v1 CCF consistency receipt against an older
//!                                                 root the caller holds (src/scitt_consistency.rs); prints
//!                                                 the result as JSON
//!   coverage-report                            -> JSON self-declaration of the subcommands above (single
//!                                                  source of truth consumed by scripts/rust_parity_gate.py
//!                                                  in the Python repo — never hand-duplicate this list)

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::exit;

mod scitt;
mod scitt_consistency;
mod scitt_transparent;

use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Strict JSON: reject a duplicate key at every object level (the C1 Bishop-Fox
// parser-differential defense — Python rejects it via _strict_json; we must too).
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// I-JSON-GANZZAHLDOMAIN — die EINE Zahlenregel, auf beiden Seiten dieselbe.
//
// OWNER-ANORDNUNG OA-2f7da83522 vom 10.09.2026, woertlich: „Eine Zahlenregel auf beiden Seiten.
// Ganzzahl-Literale ausserhalb plus minus 2^53 minus 1 lehnen Python und Rust ab, Rust im
// Ganzzahlpfad visit_i64 visit_u64 visit_i128, nicht in visit_f64."
//
// DIE GRENZE IST NICHT HIER ERFUNDEN. Sie steht auf der Python-Seite in rfc8785/_impl.py Zeile 23
// und 24 (`_INT_MAX = 2**53 - 1`, `_INT_MIN = -(2**53) + 1`) und wirft dort `IntegerDomainError`.
// Diese Konstanten bilden dieselbe Regel ab, damit BEIDE Implementierungen denselben Wert
// abweisen — der Sinn des zweiten Verifizierers ist Uebereinstimmung, nicht eigene Strenge.
//
// WARUM AUSDRUECKLICH NICHT IN `visit_f64`, und das ist der Punkt, an dem mein erster Vorschlag
// falsch war: JEDER Double ab 2^53 ist ganzzahlig. Eine Ganzzahlpruefung im Float-Pfad wuerde
// deshalb `1e+21` und `2^68` abweisen — beides sind LEGITIME Zeilen aus Anhang B von RFC 8785.
// Der Split waere damit nicht geschlossen, sondern nur auf die andere Seite gewandert.
//
// DIE FLOAT-GEGEN-FLOAT-KOLLISION BLEIBT und ist kein Defekt: dass 9223372036854775807.0 und
// 9223372036854775808.0 auf denselben Double fallen, ist eine Eigenschaft von IEEE 754 und damit
// von RFC 8785. Sie steht im Register als Eigenschaft, nicht als Befund (Owner-Entscheid, selbe
// Karte). Was der Fix schliesst, ist die Kollision zwischen einem GANZZAHL-Literal und einem
// Float-Literal — nach ihm wird das Ganzzahl-Literal abgewiesen, und es bleibt nur ein Weg.
const IJSON_INT_MAX: i128 = 9_007_199_254_740_991; // 2^53 - 1
const IJSON_INT_MIN: i128 = -9_007_199_254_740_991; // -(2^53) + 1
const DOMAIN_MELDUNG: &str =
    "integer literal outside the I-JSON safe range [-(2^53)+1, 2^53-1] (RFC 7493 section 2.2); \
     Python's rfc8785 raises IntegerDomainError for the same value";

fn pruefe_ganzzahl_domain(v: i128) -> Result<(), &'static str> {
    if !(IJSON_INT_MIN..=IJSON_INT_MAX).contains(&v) {
        return Err(DOMAIN_MELDUNG);
    }
    Ok(())
}

struct StrictValue(serde_json::Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = serde_json::Value;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value with no duplicate object keys")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                pruefe_ganzzahl_domain(i128::from(v)).map_err(de::Error::custom)?;
                Ok(serde_json::Value::Number(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                pruefe_ganzzahl_domain(i128::from(v)).map_err(de::Error::custom)?;
                Ok(serde_json::Value::Number(v.into()))
            }
            // DER SCHLUSS-ARM DES GANZZAHLPFADS. serde_json ohne `arbitrary_precision` reicht
            // heute keine 128-Bit-Ganzzahl durch — es faellt jenseits von u64 auf f64. Der Arm
            // steht trotzdem, weil eine Regelmenge ohne Sonst genau die Bauart ist, an der dieses
            // Repo zweimal gemessen gescheitert ist (S78, und der Korpus-Filter im crosscheck).
            // Ein Pfad, der heute nicht getroffen wird, ist morgen ein Loch.
            fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                pruefe_ganzzahl_domain(v).map_err(de::Error::custom)?;
                i64::try_from(v)
                    .map(|n| serde_json::Value::Number(n.into()))
                    .map_err(|_| de::Error::custom("integer out of i64 range"))
            }
            fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let n = i128::try_from(v).map_err(|_| de::Error::custom(DOMAIN_MELDUNG))?;
                pruefe_ganzzahl_domain(n).map_err(de::Error::custom)?;
                u64::try_from(v)
                    .map(|u| serde_json::Value::Number(u.into()))
                    .map_err(|_| de::Error::custom("integer out of u64 range"))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(serde_json::Value::Number)
                    .ok_or_else(|| de::Error::custom("non-finite float is not valid JSON"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v.to_owned()))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(StrictValue(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(serde_json::Value::Array(out))
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen: HashSet<String> = HashSet::new();
                let mut obj = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if !seen.insert(k.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON key: {k}")));
                    }
                    let StrictValue(v) = map.next_value()?;
                    obj.insert(k, v);
                }
                Ok(serde_json::Value::Object(obj))
            }
        }
        d.deserialize_any(V).map(StrictValue)
    }
}

/// Ganzzahl-LITERALE ausserhalb der I-JSON-Domain, lexikalisch am Rohtext erkannt.
///
/// WARUM DIESE STELLE ZUSAETZLICH ZUM VISITOR NOETIG IST, gemessen 11.09.2026: die
/// Owner-Anordnung OA-2f7da83522 nennt den Ganzzahlpfad `visit_i64 visit_u64 visit_i128`. Die
/// ersten beiden greifen; `visit_i128` wird von `serde_json` OHNE `arbitrary_precision` NIE
/// gerufen — ein Ganzzahl-Literal jenseits von u64 wird sofort auf `f64` abgebildet, und der
/// Ganzzahlpfad kommt gar nicht vor. Gemessen an `{"v":295147905179352825856}` (2^68): Python
/// wirft IntegerDomainError, Rust lieferte eine Wurzel. Der Visitor allein erfuellt das
/// Fertig-Kriterium der Anordnung also nicht.
///
/// GEPRUEFT WIRD DAS LITERAL, NICHT DER WERT, und genau darin liegt die Trennung, die die
/// Anordnung verlangt: ein Zahl-Token OHNE `.`, `e` oder `E` ist ein Ganzzahl-Literal und faellt
/// unter die Domain-Regel; sobald eines dieser Zeichen vorkommt, ist es ein Float-Literal und
/// bleibt unangetastet. Damit passieren `1e21`, `2.9514790517935283e20` und
/// `295147905179352825856.0` unveraendert — die Anhang-B-Zeilen von RFC 8785, die der Owner
/// ausdruecklich schuetzt. `visit_f64` bleibt unberuehrt.
///
/// KEIN JSON-NACHBAU: gesucht werden Zahl-Token in der Byte-Folge, Zeichenketten werden dabei
/// uebersprungen (ein Ziffernblock in einem String ist keine Zahl). Die eigentliche Struktur
/// prueft danach weiterhin serde_json.
///
/// The integer literal `-0` (review of pull request 544 at cb219c81): Python reads it as the integer 0,
/// serde_json reads it as the float -0.0, so a reader that asks for an integer refused it here and not in
/// Python. The function returns the offset of the minus sign of each such literal, and `strict_parse` reads
/// a space there. The float literals `-0.0` and `-0e0` are not integer literals and stay floats, as in Python.
fn ganzzahl_literale_pruefen(bytes: &[u8]) -> Result<Vec<usize>, String> {
    let mut minus_zero = Vec::new();
    let mut i = 0usize;
    let n = bytes.len();
    while i < n {
        let c = bytes[i];
        if c == b'"' {
            // Zeichenkette ueberspringen, Escapes beachten.
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    break;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        let beginnt_zahl = c == b'-' && i + 1 < n && bytes[i + 1].is_ascii_digit();
        if !(c.is_ascii_digit() || beginnt_zahl) {
            i += 1;
            continue;
        }
        // Ein Zahl-Token darf nicht mitten in einem Bezeichner beginnen.
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        if c == b'-' {
            i += 1;
        }
        let mut ist_float = false;
        while i < n {
            let b = bytes[i];
            if b.is_ascii_digit() {
                i += 1;
            } else if b == b'.' || b == b'e' || b == b'E' || b == b'+' || b == b'-' {
                if b == b'.' || b == b'e' || b == b'E' {
                    ist_float = true;
                }
                i += 1;
            } else {
                break;
            }
        }
        if ist_float {
            continue;
        }
        let text =
            std::str::from_utf8(&bytes[start..i]).map_err(|_| "invalid utf-8".to_string())?;
        if text == "-0" {
            minus_zero.push(start);
        }
        match text.parse::<i128>() {
            Ok(v) => pruefe_ganzzahl_domain(v).map_err(|e| e.to_string())?,
            // Mehr Stellen als i128 traegt: erst recht ausserhalb der I-JSON-Domain.
            Err(_) => return Err(DOMAIN_MELDUNG.to_string()),
        }
    }
    Ok(minus_zero)
}

// ---------------------------------------------------------------------------
// STRUKTURBUDGET (LAUF11-L1, P0). Deep Gate Lauf 11 mass: ein echtes, RFC-8785-kanonisches,
// gueltig signiertes DSSE-Ziel mit einem Feld ueber 1 MB laesst Python mit `exit 2` abbrechen
// (`verification budget exceeded: string_len = 1333724 > limit 1000000`), waehrend dieser
// Verifizierer `exit 0` und `{"lineage":"VERIFIED"}` meldete. Ein `grep` ueber diese Datei nach
// `budget|json_nodes|json_depth|string_len|input_bytes` lieferte 0 Treffer; die einzigen
// Konstanten waren MAX_CHAIN_DEPTH und MAX_EDGES_PER_RECEIPT, beide unverwandt, und `read_file`
// war ein nacktes `std::fs::read`.
//
// WARUM DAS ZAEHLT: dieser Verifizierer IST die unabhaengige Instanz der Release-Zusage
// (SPEC.md, "Independent Rust cross-verification"). Bestaetigt er eine Abstammung, bei der die
// erste Instanz aus Sicherheitsgruenden gar nicht prueft, ist die Unabhaengigkeit ein Schaden
// statt einer Absicherung.
//
// DIE ZAHLEN SIND DIESELBEN WIE IN PYTHON und duerfen nicht driften. Damit das nicht von einem
// Kommentar abhaengt, gibt der Unterbefehl `budget` sie als JSON aus, und ein Test der
// Python-Suite vergleicht sie mit `DEFAULT_BUDGET` — gemessen wird, was der Binary WIRKLICH
// benutzt, nicht was im Quelltext steht.
const BUDGET_INPUT_BYTES: usize = 8_388_608;
const BUDGET_JSON_NODES: usize = 200_000;
const BUDGET_JSON_DEPTH: usize = 64;
const BUDGET_STRING_LEN: usize = 1_000_000;
// LAUF12-L1 (P0, zweimal ausgefuehrt gemessen): `signatures` und `witnesses`. Python kennt zwoelf
// Achsen, dieser Verifizierer kannte nach Lauf 11 vier — und Lauf 12 fuhr ein Ziel mit 601 Signaturen
// (Python: fail-closed, Limit 512; Rust: OK, exit 0) und ein Trust Pack mit 300 root-keyIds (Python:
// structure_ok=false, Limit 256; Rust: root_threshold_met=true). Eine Nachbildung, die nur die beim
// ERSTEN Fund gemessenen Achsen kennt, ist selbst eine Stichprobe. Hier stehen deshalb ALLE Achsen,
// die dieser Binary auf einem seiner Pfade durchsetzt; `budget` gibt genau diese MENGE aus, und die
// Python-Seite vergleicht die Menge, nicht nur die Werte.
const BUDGET_SIGNATURES: usize = 512;
const BUDGET_WITNESSES: usize = 256;
// The steps of an inclusion proof in a bundle (Python `budget.merkle_path`, read by `bundle.py` before
// it decodes a single step). Review of 6.6.1, round r3b: `verify_bundle` here decoded every step of a
// proof of any length, so a proof of 257 steps with one that is not base64 was malformed here (exit 2)
// and a failed inclusion check in Python (exit 1).
const BUDGET_MERKLE_PATH: usize = 256;

/// Die Achsen, die dieser Binary durchsetzt — EINE Liste, aus der `budget` und die Tests lesen.
const BUDGET_ACHSEN: &[(&str, usize)] = &[
    ("input_bytes", BUDGET_INPUT_BYTES),
    ("json_nodes", BUDGET_JSON_NODES),
    ("json_depth", BUDGET_JSON_DEPTH),
    ("string_len", BUDGET_STRING_LEN),
    ("signatures", BUDGET_SIGNATURES),
    ("witnesses", BUDGET_WITNESSES),
    ("merkle_path", BUDGET_MERKLE_PATH),
];

fn budget_json() -> String {
    let felder: Vec<String> = BUDGET_ACHSEN
        .iter()
        .map(|(name, wert)| format!("\"{name}\":{wert}"))
        .collect();
    format!("{{{}}}", felder.join(","))
}

/// LAUF12-L1 (P1, ausgefuehrt): `string_len` zaehlt in Python CODEPOINTS (`len(str)`), hier zaehlte
/// `s.len()` UTF-8-BYTES. Dieselbe Datei mit 1.000.000 Codepoints eines Vier-Byte-Zeichens: Python
/// nahm sie an, dieser Verifizierer wies sie ab (4.000.000 > 1.000.000). Die Richtung war "Rust
/// strenger", also kein Bypass — aber zwei Urteile ueber ein Dokument sind der Fehler, gegen den ein
/// Zweitverifizierer steht. `input_bytes` bleibt bewusst in Bytes: dort misst Python ebenfalls Bytes.
fn zeichen(s: &str) -> usize {
    s.chars().count()
}

/// Die Meldungsform ist die von Python, damit ein Differentialtest beide Seiten vergleichen kann.
fn budget_ueberschritten(dimension: &str, got: usize, limit: usize) -> String {
    format!("verification budget exceeded: {dimension} = {got} > limit {limit}")
}

/// Knoten, Tiefe und Zeichenkettenlaenge eines geparsten Dokuments — iterativ, nicht rekursiv:
/// eine Tiefenpruefung, die selbst den Stack sprengt, ist keine.
fn strukturbudget_pruefen(value: &serde_json::Value) -> Result<(), String> {
    let mut stapel: Vec<(&serde_json::Value, usize)> = vec![(value, 1)];
    let mut knoten: usize = 0;
    while let Some((v, tiefe)) = stapel.pop() {
        if tiefe > BUDGET_JSON_DEPTH {
            return Err(budget_ueberschritten(
                "json_depth",
                tiefe,
                BUDGET_JSON_DEPTH,
            ));
        }
        match v {
            serde_json::Value::String(s) => {
                let n = zeichen(s);
                if n > BUDGET_STRING_LEN {
                    return Err(budget_ueberschritten("string_len", n, BUDGET_STRING_LEN));
                }
            }
            serde_json::Value::Array(items) => {
                knoten += items.len();
                if knoten > BUDGET_JSON_NODES {
                    return Err(budget_ueberschritten(
                        "json_nodes",
                        knoten,
                        BUDGET_JSON_NODES,
                    ));
                }
                for it in items {
                    stapel.push((it, tiefe + 1));
                }
            }
            serde_json::Value::Object(map) => {
                knoten += map.len();
                if knoten > BUDGET_JSON_NODES {
                    return Err(budget_ueberschritten(
                        "json_nodes",
                        knoten,
                        BUDGET_JSON_NODES,
                    ));
                }
                for (k, val) in map {
                    // DER SCHLUESSEL ZAEHLT MIT. Python schloss genau diese Achse am 2026-09-09
                    // (Fund S80: der Schluessel bekam weder Schranke noch Abweisung); eine
                    // Nachbildung, die ihn auslaesst, waere von Anfang an die halbe Pruefung.
                    let nk = zeichen(k);
                    if nk > BUDGET_STRING_LEN {
                        return Err(budget_ueberschritten("string_len", nk, BUDGET_STRING_LEN));
                    }
                    stapel.push((val, tiefe + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn strict_parse(bytes: &[u8]) -> Result<serde_json::Value, String> {
    // LAUF11-L1: die Eingangsgroesse VOR dem Parsen — ein Dokument, das die Schranke reisst, soll
    // nicht erst vollstaendig in einen Baum verwandelt werden.
    if bytes.len() > BUDGET_INPUT_BYTES {
        return Err(budget_ueberschritten(
            "input_bytes",
            bytes.len(),
            BUDGET_INPUT_BYTES,
        ));
    }
    let minus_zero = ganzzahl_literale_pruefen(bytes)?;
    // A space in place of the minus sign of each integer literal -0 keeps every offset and makes it the
    // integer 0, as Python reads it. A string is never touched: the scan above skips strings.
    let eingabe: std::borrow::Cow<[u8]> = if minus_zero.is_empty() {
        std::borrow::Cow::Borrowed(bytes)
    } else {
        let mut kopie = bytes.to_vec();
        for p in minus_zero {
            kopie[p] = b' ';
        }
        std::borrow::Cow::Owned(kopie)
    };
    let mut de = serde_json::Deserializer::from_slice(&eingabe);
    let v = StrictValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    // LAUF11-L1: und die Struktur NACH dem Parsen. `strict_parse` ist der eine Eingang jedes
    // Dokuments in diesen Verifizierer — die Schranke gehoert hierher und nicht in jeden Aufrufer,
    // sonst ist sie beim naechsten neuen Unterbefehl still nicht dabei.
    strukturbudget_pruefen(&v.0)?;
    Ok(v.0)
}

// ---------------------------------------------------------------------------
// RFC 8785 JCS content root (jcs-sha256-v1): sha256 over the canonical bytes.
// serde_jcs is an INDEPENDENT RFC 8785 implementation (not Python's rfc8785).
// ---------------------------------------------------------------------------
fn jcs_bytes(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    if let Some(x) = ganzzahliger_double_ausserhalb_ijson(value) {
        let literal = serde_json::Number::from_f64(x)
            .and_then(|n| serde_jcs::to_vec(&serde_json::Value::Number(n)).ok())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        return Err(format!(
            "JCS canonicalization refused: the double {x:?} is written by RFC 8785 as the integer \
             literal {literal}, which is outside the I-JSON range +-(2^53 - 1) (RFC 7493 section \
             2.2) that the strict parser reads; Python's canonicalize_statement refuses the same value"
        ));
    }
    let geschrieben =
        serde_jcs::to_vec(value).map_err(|e| format!("JCS canonicalization failed: {e}"))?;
    // The written bytes against the input budget of the strict parser (deep gate D for 7.0.0, finding C700-L1-02),
    // as Python's canonicalize_statement checks them: an input within the budget can be written longer (a number
    // `1e15` is written as sixteen digits), and `content-root` gave a root over bytes `strict-parse` refuses. The
    // verify paths compare these bytes with a payload they read, and read an error as no match, as before.
    if geschrieben.len() > BUDGET_INPUT_BYTES {
        return Err(budget_ueberschritten(
            "input_bytes",
            geschrieben.len(),
            BUDGET_INPUT_BYTES,
        ));
    }
    Ok(geschrieben)
}

/// The I-JSON bound 2^53 - 1 as a double; it is exact in binary64.
const IJSON_INT_MAX_ALS_DOUBLE: f64 = 9_007_199_254_740_991.0;

/// The first double in `value` that RFC 8785 writes as an integer literal outside the I-JSON range, or
/// None: mirror of Python `canonical._integral_double_outside_ijson` (pull request 570, Codex thread
/// 4717077816, P1). RFC 8785 writes a double with ECMAScript Number::toString, so an integral double from
/// above 2^53 - 1 up to below 1e21 becomes an integer literal (`9007199254740992` for 2.0^53), and the
/// strict parser of either verifier refuses that literal. Python's `canonicalize_statement` refuses such a
/// double before any byte is written; until this change `content-root` here gave a root for
/// `{"v":9007199254740992.0}` where Python's object path refused it, two answers for one content-root
/// operation. Only a double is read: an integer literal outside the range never gets this far, the
/// parser refused it (`ganzzahl_literale_pruefen`). The parser itself is not changed and still reads the
/// float literal, as `loads_strict` does (OA-2f7da83522). Iterative, like `strukturbudget_pruefen`.
fn ganzzahliger_double_ausserhalb_ijson(value: &serde_json::Value) -> Option<f64> {
    let mut stapel: Vec<&serde_json::Value> = vec![value];
    while let Some(v) = stapel.pop() {
        match v {
            serde_json::Value::Object(map) => stapel.extend(map.values()),
            serde_json::Value::Array(items) => stapel.extend(items.iter()),
            serde_json::Value::Number(n) if n.is_f64() => {
                if let Some(x) = n.as_f64() {
                    if x.fract() == 0.0 && x.abs() > IJSON_INT_MAX_ALS_DOUBLE && x.abs() < 1e21 {
                        return Some(x);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn content_root_hex(value: &serde_json::Value) -> Result<String, String> {
    let canon = jcs_bytes(value)?;
    let mut h = Sha256::new();
    h.update(&canon);
    Ok(hex::encode(h.finalize()))
}

// ---------------------------------------------------------------------------
// DSSE PAE + Ed25519 verify (RFC 8032). PAE = "DSSEv1 SP LEN(type) SP type SP LEN(body) SP body".
// ---------------------------------------------------------------------------
fn dsse_pae(payload_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(body);
    out
}

// Wire-form canonicality (deep gate 2026-09-05, L1-600-01 / RT-08): a signed artefact has EXACTLY ONE
// accepted wire form, and this verifier must agree with the Python verifier about the same file.
// `base64` 0.22's STANDARD / URL_SAFE engines already refuse non-canonical pad bits and missing
// padding; what this file used to add on top was `.trim()`, which accepted surrounding whitespace
// that Python refuses -- the disagreement measured in the other direction. No trimming anywhere.
//
// Two helpers, because two formats have two rules:
//  * `b64_strict`: standard alphabet only (native bundle fields, public keys, Merkle roots).
//  * `b64_dsse`: standard OR url-safe, both padded and canonical -- the DSSE envelope spec allows
//    either alphabet for `payload` and `signatures[].sig` and says nothing about padding, so RFC 4648
//    padding is required (mirror of Python `_wire_b64.decode_b64_either`).
fn b64_strict(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("base64 decode failed: {e}"))
}

fn b64_dsse(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .map_err(|e| format!("base64 decode failed: {e}"))
}

/// The cheap part of the weak-key rule, on the bytes and with no point arithmetic: "non-canonical" when
/// y >= p, "low-order" when y is one of the five y-values of the 8-torsion subgroup (either sign). Under
/// a low-order key a signature made with no private key verifies (the fixed R = identity, S = 0 for every
/// message under the identity point, after a few tries under the other points of small order), and nobody
/// holds a private key (deep gate Z195, L1-Z195-01..03). A non-canonical spelling is refused for its
/// encoding: of the nineteen, only y = p and y = p + 1 also spell points of small order
/// (`grund_der_schwaeche`). A key that passes has exactly one encoding, so counting distinct key bytes
/// counts distinct points. This is Python `signature._ed25519_y_class`, the part `verify_ed25519_pinned`
/// asks before the equation: `ed25519_signatur_gilt` asks it for the key and for R, and a pin asks
/// `schwaeche_eines_vertrauensankers`, which adds the mixed-order answer.
fn schwaeche_der_kodierung(schluessel: &[u8; 32]) -> Option<&'static str> {
    // The x-sign bit is not part of y.
    let mut y = *schluessel;
    y[31] &= 0x7f;
    // p = 2^255 - 19, little-endian: ed ff .. ff 7f. With bit 255 cleared, y >= p iff bytes 1..=30
    // are 0xff, byte 31 is 0x7f and byte 0 is at least 0xed.
    if y[31] == 0x7f && y[1..31].iter().all(|b| *b == 0xff) && y[0] >= 0xed {
        return Some("non-canonical");
    }
    // The torsion y-values: 0 (order 4), 1 (identity), p - 1 (order 2) and the two order-8 values,
    // computed from the same encodings Python's `_low_order_ed25519_y` reads.
    let null = [0u8; 32];
    let mut eins = [0u8; 32];
    eins[0] = 1;
    let mut p_minus_1 = [0xffu8; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    let ordnung_8 = [
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ];
    if y == null || y == eins || y == p_minus_1 {
        return Some("low-order");
    }
    for h in ordnung_8 {
        let mut t: [u8; 32] = hex::decode(h)
            .expect("fixed hex")
            .try_into()
            .expect("32 bytes");
        t[31] &= 0x7f;
        if y == t {
            return Some("low-order");
        }
    }
    None
}

/// The key decodes as a point of the curve and that point is not in the prime-order subgroup: with the
/// cheap rule passed (so not the neutral element and not of small order) it is a point of order L plus a
/// point of small order. A key that does not decode at all is not "mixed": `schwaeche_eines_vertrauensankers`
/// names it "non-point" before it asks this, as Python does where `_ed25519_decode_point` answers None for
/// it. With `kein_punkt` the only places outside the signature check that build a dalek key to ask a
/// question about a pin; they verify nothing.
fn punkt_ist_gemischt(schluessel: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(schluessel).is_ok_and(|vk| !vk.to_edwards().is_torsion_free())
}

/// The 32 bytes decode to no point of the curve (RFC 8032 section 5.1.3): dalek's decoding fails. With the
/// cheap rule passed (y < p) that is a y without a square root, the case Python's `_ed25519_decode_point`
/// answers None for. Since 7.0.1 (review of the candidate, round 1, finding 1) the pin rule names such a
/// key; before, a policy that pinned one was loaded and then verified nothing.
fn kein_punkt(schluessel: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(schluessel).is_err()
}

/// Mirror of Python `signature.ed25519_trust_anchor_weakness`: why a 32-byte key cannot stand as a
/// TRUSTED Ed25519 identity, or `None` when it can. The same rule in the same order, on the bytes, so
/// both verifiers refuse the same keys: the cheap part (`schwaeche_der_kodierung`: "non-canonical",
/// "low-order"), then "non-point" (the bytes decode to no point of the curve, so no signature verifies
/// under them) and then "mixed-order": a point of order L plus a point of small order. Signing under
/// such a key still needs the secret of its prime-order part, so it is no forgery; but its owner can
/// sign under each of the eight spellings A + T of one key by grinding the nonce, so one party fills
/// several seats of a quorum that counts distinct key bytes (SPEC section 4b). Every site that takes a
/// PIN asks this function; the signature check `ed25519_signatur_gilt` refuses the same keys itself,
/// after the equation. Since 6.6.1 the in-band key of a bundle comes here too (`verify_bundle`).
fn schwaeche_eines_vertrauensankers(schluessel: &[u8; 32]) -> Option<&'static str> {
    if let Some(schwaeche) = schwaeche_der_kodierung(schluessel) {
        return Some(schwaeche);
    }
    if kein_punkt(schluessel) {
        return Some("non-point");
    }
    if punkt_ist_gemischt(schluessel) {
        return Some("mixed-order");
    }
    None
}

/// Mirror of Python `signature.TRUST_ANCHOR_REFUSAL`: why each answer of
/// `schwaeche_eines_vertrauensankers` refuses a key, word for word, so a refusal reads the same on
/// both sides and names the forgery only where it holds (gate run 2, iteration 2, R2I2A-01).
fn grund_der_schwaeche(schwaeche: &str) -> &'static str {
    match schwaeche {
        "low-order" => "a signature made with no private key verifies under a point of small order",
        "non-canonical" => {
            "a trusted key has exactly one encoding (y < p), and y = p and y = p + 1 also spell \
             points of small order"
        }
        "mixed-order" => {
            "a trusted key is a point of order L: a point of order L plus a point of small order lets \
             its holder sign under each of eight spellings of one key, so one party fills several seats"
        }
        "non-point" => {
            "a trusted key is a point of order L, and these 32 bytes decode to no point of the curve \
             (RFC 8032 section 5.1.3), so no signature verifies under them"
        }
        _ => "a trusted Ed25519 key is exactly 32 bytes",
    }
}

/// The order L of the prime-order subgroup (RFC 8032 section 5.1), little-endian.
const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// S of a 64-byte signature, read little-endian, is below L (RFC 8032 section 5.1.7).
fn s_unter_l(sig: &[u8; 64]) -> bool {
    for i in (0..32).rev() {
        let (s, l) = (sig[32 + i], ED25519_L_LE[i]);
        if s != l {
            return s < l;
        }
    }
    false
}

/// THE ONE Ed25519 CHECK of this binary, the mirror of Python `signature.verify_ed25519` (profile of
/// draft-gruszka-audit-decision-receipts-14, section 3.2 step 3): S below L; the key is a canonical
/// encoding that is not of small order (the cheap rule `schwaeche_der_kodierung`) and a point of order
/// L, so a mixed-order key verifies nothing (asked AFTER the equation, so a signature that does not verify
/// costs what it did before; the pin rule `schwaeche_eines_vertrauensankers` names the same keys earlier
/// where a pin is loaded); R is a canonical encoding (the "non-canonical" answer of the cheap rule; R of
/// small order is not refused as such, as in the draft); and the COFACTORLESS equation,
/// which dalek's `verify` checks (it compares the encoding of [S]B - [k]A with the received R). Every
/// site below asks this function and none calls `verify` itself, so the copies of "weak-key rule,
/// from_bytes, verify" cannot drift apart.
fn ed25519_signatur_gilt(vk: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> bool {
    if !s_unter_l(sig) {
        return false;
    }
    let r: [u8; 32] = sig[..32].try_into().expect("32 bytes");
    if schwaeche_der_kodierung(&r) == Some("non-canonical") {
        return false;
    }
    if schwaeche_der_kodierung(vk.as_bytes()).is_some() {
        return false;
    }
    // After the two refusals the key is not the neutral element, so "torsion free" means order L.
    vk.verify(msg, &Signature::from_bytes(sig)).is_ok() && vk.to_edwards().is_torsion_free()
}

// S106: Python's wording for the two empty-container cases, so a reason reads the same on both sides.
const LEERE_SIGNATURLISTE: &str = "DSSE envelope.signatures must be a non-empty list";
const LEERER_PAYLOADTYPE: &str = "DSSE envelope.payloadType must be a non-empty string";
// Deep gate of 7.0.0, C700-L3-01: Python `dsse.NO_SIGNATURE_ENTRY`, word for word.
const KEIN_SIGNATUREINTRAG: &str = "DSSE envelope.signatures holds no entry with a string sig";

// The in-toto Statement payload type every proofbundle receipt/statement is signed under. The
// relation paths pin it (mirror of Python's payload_type pin in dsse.verify_envelope); the generic
// verify-dsse subcommand passes None so it stays a type-agnostic DSSE primitive.
const INTOTO_STATEMENT_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const INTOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Why a parsed payload is not an in-toto Statement v1, or None: mirror of Python
/// `_statement_payload.load_statement_strict` (a JSON object) and `statement_type_problem` (an exact
/// `_type`). Deep gate Z195, L3-Z195-01: the Python verifiers built `_type` when they emitted and never
/// read it back, so a receipt with `_type` absent, null or v0.1 reached structure_ok=true. Python now
/// refuses such a payload before any predicate is read; this side does the same, or the two would
/// disagree on exactly those bytes.
///
/// The subject is part of the same gate since 2026-10-17 (mirror of `statement_subject_problem`): on main
/// 570dd164 this verifier exited 0 on both relation subcommands and on the trust-pack threshold for a
/// statement without a subject, with an empty subject, with subject null and with an entry without a
/// digest, and so did Python on the same bytes. Both now refuse them, in Python's words within the
/// limits `py_str_repr` and `python_typname` name.
fn statement_typ_problem(statement: &serde_json::Value) -> Option<String> {
    if !statement.is_object() {
        return Some("DSSE payload is not a JSON object — not an in-toto Statement".into());
    }
    match statement.get("_type") {
        None => {
            return Some(format!(
                "DSSE payload is not an in-toto Statement v1: _type is absent, expected '{INTOTO_STATEMENT_TYPE}'"
            ))
        }
        Some(serde_json::Value::String(s)) if s == INTOTO_STATEMENT_TYPE => {}
        Some(v) => {
            return Some(format!(
                "DSSE payload is not an in-toto Statement v1: _type is {}, expected '{INTOTO_STATEMENT_TYPE}'",
                wie_render_safe_zeigt(v)
            ))
        }
    }
    statement_subjekt_problem(statement)
        .map(|p| format!("DSSE payload is not an in-toto Statement v1: {p}"))
}

/// The hash functions of Python `_statement_payload._HASH_FUNCTIONS`, by the name hashlib knows them
/// under, beside the length of their hex output: the one table for the form of a subject digest. Every
/// other algorithm name needs only a non-empty string.
const HASH_FUNKTIONEN: &[(&str, usize)] = &[
    ("md5", 32),
    ("sha1", 40),
    ("sha224", 56),
    ("sha256", 64),
    ("sha384", 96),
    ("sha512", 128),
    ("sha512_224", 56),
    ("sha512_256", 64),
    ("sha3_224", 56),
    ("sha3_256", 64),
    ("sha3_384", 96),
    ("sha3_512", 128),
];

/// Python's `type(v).__name__` for a value as its strict JSON reader builds it.
///
/// NAMED LIMIT (second reading of 2026-10-18): serde_json reads the literal `-0` as a float and Python
/// as an int, and the parsed value no longer says which literal it was, so `-0` is "float" here and
/// "int" there. An integer outside the I-JSON range never reaches this function: this verifier refuses
/// it when it parses, Python names the subject first. Both exit 2.
fn python_typname(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "NoneType",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => "int",
        serde_json::Value::Number(_) => "float",
        serde_json::Value::String(_) => "str",
        serde_json::Value::Array(_) => "list",
        serde_json::Value::Object(_) => "dict",
    }
}

/// Mirror of Python `_statement_payload._digest_set_problem`: what is wrong with a DigestSet, or None.
fn digest_set_problem(v: &serde_json::Value) -> Option<String> {
    let Some(obj) = v.as_object() else {
        return Some(format!(
            "digest must be a DigestSet object, got {}",
            python_typname(v)
        ));
    };
    if obj.is_empty() {
        return Some("digest is empty".into());
    }
    for (alg, wert) in obj {
        if alg.is_empty() {
            return Some("digest has an empty algorithm name".into());
        }
        let hexwert = match wert {
            serde_json::Value::String(s) if !s.is_empty() => s,
            _ => {
                let kurz: String = alg.chars().take(40).collect();
                return Some(format!(
                    "digest {} must be a non-empty string",
                    py_str_repr(&kurz)
                ));
            }
        };
        for (name, laenge) in HASH_FUNKTIONEN {
            if alg == name
                && (hexwert.chars().count() != *laenge
                    || !hexwert
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            {
                return Some(format!(
                    "digest {} must be {laenge} lowercase hex characters",
                    py_str_repr(alg)
                ));
            }
        }
    }
    None
}

/// Mirror of Python `_statement_payload.statement_subject_problem`: why the subject of a Statement
/// object names no artifact an in-toto consumer could match by digest, or None.
fn statement_subjekt_problem(statement: &serde_json::Value) -> Option<String> {
    let Some(subject) = statement.get("subject") else {
        return Some(
            "subject is required: a non-empty array of ResourceDescriptors, each with a digest"
                .into(),
        );
    };
    let Some(eintraege) = subject.as_array() else {
        return Some(format!(
            "subject must be an array of ResourceDescriptors, got {}",
            python_typname(subject)
        ));
    };
    if eintraege.is_empty() {
        return Some("subject must name at least one artifact, got an empty array".into());
    }
    for (i, eintrag) in eintraege.iter().enumerate() {
        let Some(obj) = eintrag.as_object() else {
            return Some(format!(
                "subject[{i}] must be a ResourceDescriptor object, got {}",
                python_typname(eintrag)
            ));
        };
        let Some(digest) = obj.get("digest") else {
            return Some(format!(
                "subject[{i}] MUST carry digest (subject artifacts are matched by digest alone)"
            ));
        };
        if let Some(p) = digest_set_problem(digest) {
            return Some(format!("subject[{i}]: {p}"));
        }
    }
    None
}

/// A value as Python shows it with a plain `repr()`, as for the payloadType pin. A review lens on PR
/// 282 measured the `_type` refusal of a wrong string in double quotes here and in single quotes in
/// Python, and the second reading of 2026-10-18 measured `null` here against `None` there, and an
/// algorithm name with U+0085 raw here and escaped there: both came from a second, weaker copy of
/// `repr()` beside `py_str_repr`. That copy is gone; strings, lists, objects, null and the booleans go
/// through `py_repr`.
///
/// Named limits: those of `py_str_repr` (exact through U+00FF, an approximation of `str.isprintable`
/// above it) and of `py_repr` (a float in exponent form).
fn wie_python_zeigt(v: &serde_json::Value) -> String {
    py_repr(Some(v))
}

/// A value as `budget.render_safe` shows it in a refusal, where Python uses it: `_type`
/// (`_statement_payload.py`) and a trust-pack key's `alg` (`trust_pack.py`). Review rounds 3 and 4 of
/// fix class B (7.0.0) measured an `alg` of 300 characters, and then a list of nine entries, shown
/// whole here and elided in Python; both sides refused. The whole of `render_safe` for the values a
/// JSON reader yields is mirrored here:
///
/// - a top-level bool or number as Python writes it (`repr` for a bool, `str` for an int);
/// - otherwise `_BoundedRepr(...).repr(value)`: `reprlib.Repr` with `maxlevel` 4, `maxlist` and
///   `maxdict` 8, `maxstring` 256 (`py_render_str`). A list or object at level 0 is `[...]` or
///   `{...}` (an empty one stays `[]` or `{}`); past 8 entries `...` follows; object keys are sorted,
///   as `reprlib`'s `_possibly_sorted` sorts them (code-point order, which UTF-8 byte order keeps);
/// - then `_clip_render`: past 512 characters the first 509 and `...`.
///
/// Named limits, unchanged: a float in exponent form (`py_repr`), and an integer outside 64 bits,
/// which serde_json does not read as an integer. A nested integer of 64 bits has at most 20 digits,
/// below `maxlong` (64), so it is never elided on either side.
fn wie_render_safe_zeigt(v: &serde_json::Value) -> String {
    let roh = match v {
        serde_json::Value::Bool(_) | serde_json::Value::Number(_) => wie_python_zeigt(v),
        _ => py_begrenzt(v, 4),
    };
    if roh.chars().count() <= 512 {
        return roh;
    }
    let kopf: String = roh.chars().take(509).collect();
    format!("{kopf}...")
}

/// `reprlib.Repr.repr1` of `_BoundedRepr` at `level`, for a JSON value (see `wie_render_safe_zeigt`).
fn py_begrenzt(v: &serde_json::Value, level: i32) -> String {
    const BREITE: usize = 8;
    match v {
        serde_json::Value::String(s) => py_render_str(s),
        serde_json::Value::Array(a) => {
            if level <= 0 && !a.is_empty() {
                return "[...]".into();
            }
            let mut teile: Vec<String> = a
                .iter()
                .take(BREITE)
                .map(|x| py_begrenzt(x, level - 1))
                .collect();
            if a.len() > BREITE {
                teile.push("...".into());
            }
            format!("[{}]", teile.join(", "))
        }
        serde_json::Value::Object(m) => {
            if m.is_empty() {
                return "{}".into();
            }
            if level <= 0 {
                return "{...}".into();
            }
            let mut schluessel: Vec<&String> = m.keys().collect();
            schluessel.sort();
            let mut teile: Vec<String> = schluessel
                .iter()
                .take(BREITE)
                .map(|k| {
                    format!(
                        "{}: {}",
                        py_render_str(k),
                        py_begrenzt(&m[k.as_str()], level - 1)
                    )
                })
                .collect();
            if m.len() > BREITE {
                teile.push("...".into());
            }
            format!("{{{}}}", teile.join(", "))
        }
        _ => wie_python_zeigt(v),
    }
}

fn verify_dsse(
    envelope: &serde_json::Value,
    pubkey_b64: &str,
    expected_payload_type: Option<&str>,
) -> Result<bool, String> {
    let Some((msg, sigs)) = dsse_bestandteile(envelope, expected_payload_type)? else {
        return Ok(false);
    };
    let pk_bytes = b64_strict(pubkey_b64)?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "public key is not 32 bytes".to_string())?;
    // The key is the caller's trust anchor (a DSSE envelope carries none): a weak key verifies
    // nothing, as in Python `dsse.verify_envelope`, which answers False for it (Z195, L1-Z195-03).
    if schwaeche_eines_vertrauensankers(&pk_arr).is_some() {
        return Ok(false);
    }
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| format!("bad public key: {e}"))?;
    Ok(signatur_passt(&vk, &msg, sigs))
}

/// The key as Python's `dsse.verify_envelope` accepts it: 32 bytes that decode to a point and pass
/// the trust-anchor rule (`signature.verify_ed25519_pinned`, Z195). Anything else is `None`, and a
/// signature checked under it does not verify -- in Python that is `False`, never an error (PR 272,
/// Codex round one: the attached-target seam turned it into one).
fn ed25519_schluessel(bytes: &[u8]) -> Option<VerifyingKey> {
    let arr: [u8; 32] = bytes.try_into().ok()?;
    if schwaeche_eines_vertrauensankers(&arr).is_some() {
        return None;
    }
    VerifyingKey::from_bytes(&arr).ok()
}

/// True iff one signature of the list verifies over `msg` under `vk`; malformed entries are skipped,
/// as in Python `dsse.verify_envelope`.
fn signatur_passt(vk: &VerifyingKey, msg: &[u8], sigs: &[serde_json::Value]) -> bool {
    for s in sigs {
        let Some(sig_b64) = s.get("sig").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(sig_bytes) = b64_dsse(sig_b64) else {
            continue;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
            continue;
        };
        if ed25519_signatur_gilt(vk, msg, &sig_arr) {
            return true;
        }
    }
    false
}

/// What a DSSE signature is checked over: the PAE bytes and the envelope's signature list.
type DsseBestandteile<'a> = (Vec<u8>, &'a Vec<serde_json::Value>);

/// Everything `verify_dsse` checks before it touches a key, in Python's order: the payload, the
/// payloadType, its pin, the signature list and its cap. `Ok(None)` when the pinned type differs (a
/// verdict, not an error); `Err` for a structural fault of the envelope itself.
fn dsse_bestandteile<'a>(
    envelope: &'a serde_json::Value,
    expected_payload_type: Option<&str>,
) -> Result<Option<DsseBestandteile<'a>>, String> {
    // The payload first, as Python `dsse.verify_envelope` reads `_payload_bytes` before anything
    // else: an envelope broken in two places gives the same first reason on both sides.
    let payload_b64 = envelope
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or("envelope has no string payload")?;
    let body = b64_dsse(payload_b64)?;
    // S106 (6.2.0 E1): an EMPTY container is malformed, as in Python `dsse.verify_envelope`, which
    // raises "must be a non-empty string/list" where this verifier went on to "does not verify".
    let payload_type = envelope
        .get("payloadType")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or(LEERER_PAYLOADTYPE)?;
    // Type-confusion defense (mirror of Python dsse.verify_envelope's payload_type pin —
    // relation_statement.py:189-190 / cli.py:1241-1242): when an expected payloadType is given it
    // MUST equal the envelope's payloadType BEFORE the PAE is built. A Sign/Verify type mismatch
    // silently changes the PAE, so an envelope carrying the WRONG payloadType is rejected fail-closed
    // here instead of being authenticated under its own attacker-chosen type (Rust fail-open, fixed).
    if let Some(expected) = expected_payload_type {
        if payload_type != expected {
            return Ok(None);
        }
    }
    let msg = dsse_pae(payload_type, &body);

    // LAUF12-L1 (P0): the same cap as Python `dsse.verify_envelope` (DEFAULT_BUDGET.check
    // "signatures"), BEFORE the key and before the verify loop -- a DoS guard that only acts after
    // the work is none.
    let sigs = envelope
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or(LEERE_SIGNATURLISTE)?;
    if sigs.len() > BUDGET_SIGNATURES {
        return Err(budget_ueberschritten(
            "signatures",
            sigs.len(),
            BUDGET_SIGNATURES,
        ));
    }
    // Deep gate of 7.0.0, C700-L3-01 (P1), mirror of Python `dsse._verify_body`: a list in which no
    // entry is an object with a string `sig` holds no signature to check, and `signatur_passt` would
    // skip every entry and answer "does not verify". It is refused here, before the key and before
    // any signature, as an empty list is. One entry with a string `sig` is enough to be judged. A
    // payloadType other than the pinned one was decided above (`Ok(None)`), before every rule of the
    // list, as in Python; that order is kept.
    if !sigs
        .iter()
        .any(|s| s.get("sig").and_then(|v| v.as_str()).is_some())
    {
        return Err(KEIN_SIGNATUREINTRAG.to_string());
    }
    Ok(Some((msg, sigs)))
}

// ---------------------------------------------------------------------------
// RFC 6962 Merkle tree head over given leaf hashes (leaves already hashed, hex).
// node = SHA256(0x01 || left || right); a single leaf is its own head.
// ---------------------------------------------------------------------------
fn rfc6962_tree_head(mut level: Vec<Vec<u8>>) -> Result<String, String> {
    if level.is_empty() {
        // RFC 6962 empty tree = SHA256() of the empty string.
        let mut h = Sha256::new();
        h.update([]);
        return Ok(hex::encode(h.finalize()));
    }
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut h = Sha256::new();
                h.update([0x01]);
                h.update(&level[i]);
                h.update(&level[i + 1]);
                next.push(h.finalize().to_vec());
                i += 2;
            } else {
                next.push(level[i].clone());
                i += 1;
            }
        }
        level = next;
    }
    Ok(hex::encode(&level[0]))
}

// ---------------------------------------------------------------------------
// RFC 6962 / RFC 9162 inclusion-proof root recomputation (matches merkle.py exactly).
// ---------------------------------------------------------------------------
fn leaf_hash(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().to_vec()
}

fn node_hash(l: &[u8], r: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(l);
    h.update(r);
    h.finalize().to_vec()
}

fn root_from_inclusion(
    mut fnn: u64,
    tree_size: u64,
    computed_leaf: Vec<u8>,
    proof: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if fnn >= tree_size {
        return Err("leaf_index out of range for tree_size".into());
    }
    let mut sn = tree_size - 1;
    let mut r = computed_leaf;
    for p in proof {
        if sn == 0 {
            return Err("inclusion proof too long".into());
        }
        if (fnn & 1) == 1 || fnn == sn {
            r = node_hash(p, &r);
            if (fnn & 1) == 0 {
                while (fnn & 1) == 0 && fnn != 0 {
                    fnn >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err("inclusion proof too short".into());
    }
    Ok(r)
}

fn b64url_nopad(s: &str) -> Result<Vec<u8>, String> {
    // JWS compact segments (RFC 7515 section 2): url-safe alphabet WITHOUT padding. A padded segment is
    // a second wire form of the same bytes and is refused here as in Python `decode_b64url` (the old
    // `trim_end_matches('=')` accepted both spellings).
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| format!("base64url decode failed: {e}"))
}

// ---------------------------------------------------------------------------
// SD-JWT VC issuer-authenticity slice (partial): verifies the issuer Ed25519 signature over the
// compact SD-JWT and fail-closes on a holder-bound (`cnf`) credential whose Key Binding JWT this
// slice does not yet verify. Reproduces the sd-jwt-unsigned / forged-issuer / signed-but-unbound
// corpus verdicts; the eval-root-graft and KB-JWT-detail checks are pending slices.
// Ok(true) => the sd-jwt part is acceptable; Ok(false) => reject (contributes exit 1).
// ---------------------------------------------------------------------------

// RFC 7515 section 4.1.11 critical-header handling (Nachtrag 50b, Z309). proofbundle understands no JWS
// extension, so any `crit` present in a protected header makes the JWS invalid — the Rust mirror of
// Python `signature._reject_jws_crit`. Returns true when the header's `crit` member requires rejection
// (a header with no `crit` returns false, unchanged). Every RFC-named defect — `crit` not a non-empty
// array, a non-string or duplicate name, a base-spec (registered) parameter, or a name absent from the
// header — rejects, and a well-formed `crit` still rejects because no extension is understood. The set
// of understood extensions is empty by construction, matching Python's empty `_UNDERSTOOD_JWS_CRIT`.
fn jws_crit_rejected(header: &serde_json::Value) -> bool {
    let crit = match header.get("crit") {
        None => return false,
        Some(c) => c,
    };
    let arr = match crit.as_array() {
        Some(a) if !a.is_empty() => a,
        _ => return true, // not a non-empty array
    };
    const REGISTERED: &[&str] = &[
        "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit", "enc",
        "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c",
    ];
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for v in arr {
        let name = match v.as_str() {
            Some(s) => s,
            None => return true, // a non-string entry
        };
        if !seen.insert(name) {
            return true; // a duplicate name
        }
        if REGISTERED.contains(&name) {
            return true; // a base-spec parameter is never a crit extension
        }
        if header.get(name).is_none() {
            return true; // a named parameter absent from the header
        }
    }
    // Well-formed, but proofbundle understands no JWS extension => invalid.
    true
}

/// Python's truth value of a JSON value, `bool(x)`: null, false, 0, 0.0, "", [] and {} are false.
fn py_wahr(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64() != Some(0.0),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(o) => !o.is_empty(),
    }
}

/// `bundle._require_int` for a field of `merkle`: missing, or a value that is no JSON integer, is malformed
/// (Err). Any integer is read; a negative one is no index and no size of a tree and comes back as None, which
/// `verify_bundle` records as a failed inclusion check, as Python's `merkle.verify_inclusion` answers False.
fn merkle_ganzzahl(mk: &serde_json::Value, key: &str) -> Result<Option<u64>, String> {
    match mk.get(key) {
        None => Err(format!("missing merkle.{key}")),
        Some(v) if v.is_u64() => Ok(v.as_u64()),
        Some(v) if v.is_i64() => Ok(None),
        Some(_) => Err(format!("field merkle.{key} must be an integer")),
    }
}

fn verify_sdjwt_issuer(
    sd: &serde_json::Value,
    bundle_payload: &serde_json::Value,
    merkle_root_b64: &str,
) -> Result<bool, String> {
    let compact = sd
        .get("compact")
        .and_then(|v| v.as_str())
        .ok_or("sd_jwt_vc.compact must be a string")?;
    // THE KEY AS bundle.py READS IT, AND BEFORE THE COMPACT FORM (review of 6.6.1, round r3b). Python takes
    // `sd_jwt_vc.issuer_public_key_b64` when its value is true (`if sd.get(...)`) and decodes it as strict
    // base64, a defect being malformed (exit 2); a value it reads as false is no key. All that follows is
    // `sdjwt.verify_sd_jwt`, which never raises: a defect of the compact form, the key or the signature is a
    // check that does not hold (exit 1). Here a key that was no string counted as no key, the key was decoded
    // after the compact form, and three defects were malformed: a segment that is not base64url, a key of
    // another length and a key that is not a point. Since `verify_bundle` reads on after a failed signature,
    // each of them decided the exit of such a bundle too.
    let issuer_pk = match sd.get("issuer_public_key_b64") {
        Some(v) if py_wahr(v) => Some(match v.as_str() {
            Some(s) => {
                b64_strict(s).map_err(|e| format!("sd_jwt_vc.issuer_public_key_b64: {e}"))?
            }
            None => return Err("field sd_jwt_vc.issuer_public_key_b64 is not valid base64".into()),
        }),
        _ => None,
    };
    // No issuer public key supplied => the disclosures are unauthenticated (bundle.py WP-C2) => reject.
    let Some(pk) = issuer_pk else {
        return Ok(false);
    };
    let parts: Vec<&str> = compact.split('~').collect();
    let jwt: Vec<&str> = parts[0].split('.').collect();
    if jwt.len() != 3 {
        return Ok(false);
    }
    let (hdr_b64, pl_b64, sig_b64) = (jwt[0], jwt[1], jwt[2]);
    // strict-parse header + payload (a duplicate JSON key here is a parser-differential => reject).
    let (Ok(hdr_roh), Ok(pl_roh)) = (b64url_nopad(hdr_b64), b64url_nopad(pl_b64)) else {
        return Ok(false);
    };
    let header = match strict_parse(&hdr_roh) {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };
    let payload = match strict_parse(&pl_roh) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    if !header.is_object() || !payload.is_object() {
        return Ok(false);
    }
    // Nachtrag 50b (Z309): RFC 7515 section 4.1.11 — a critical header parameter the verifier does not
    // understand makes the JWS invalid. proofbundle understands no JWS extension, so any `crit` present
    // in the issuer protected header rejects, exactly as Python `sdjwt.verify_sd_jwt` does after Nachtrag
    // 50 (so Python MALFORMED and Rust VERIFIED can no longer diverge on `crit`). Checked right after the
    // header object check and before `alg`.
    if jws_crit_rejected(&header) {
        return Ok(false);
    }
    if header.get("alg").and_then(|v| v.as_str()) != Some("EdDSA") {
        return Ok(false);
    }
    // issuer Ed25519 signature over the signing input `header_b64.payload_b64`. A key of another length or
    // one that is not a point verifies nothing, as `verify_ed25519_pinned` answers False for it.
    let Ok(pk_arr) = <[u8; 32]>::try_from(pk.as_slice()) else {
        return Ok(false);
    };
    // Python `sdjwt._ISSUER_SIG_VERIFIERS["EdDSA"]` is `verify_ed25519_pinned` (Z195): a weak issuer
    // key authenticates no disclosure, and the part is rejected, not malformed.
    if schwaeche_eines_vertrauensankers(&pk_arr).is_some() {
        return Ok(false);
    }
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return Ok(false);
    };
    let signing_input = format!("{hdr_b64}.{pl_b64}");
    let Ok(sig_bytes) = b64url_nopad(sig_b64) else {
        return Ok(false);
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
        return Ok(false);
    };
    if !ed25519_signatur_gilt(&vk, signing_input.as_bytes(), &sig_arr) {
        return Ok(false);
    }
    // Holder binding: an issuer-bound `cnf` requires proof-of-possession (a valid KB-JWT). This slice
    // does not yet verify the KB-JWT, so it fail-closes on any `cnf`-bound credential rather than pass an
    // unverified holder binding (this is the correct fail-closed posture; the true KB-JWT check is pending).
    if payload.get("cnf").is_some() {
        return Ok(false);
    }
    // N1 eval-root-graft: an SD-JWT that carries the always-open eval commitment `receipt.root_b64` MUST
    // bind to a proofbundle eval-claim payload (its passed/threshold/comparator/suite/issuer match the
    // signed bundle payload AND its receipt.root_b64 equals the bundle merkle root). Grafted onto a
    // non-eval payload it has nothing to bind to -> reject (matches bundle.py check_binds_bundle + the
    // _sd_jwt_carries_eval_root_commitment elif). A generic SD-JWT with no receipt commitment is in scope.
    let sd_receipt_root = payload
        .get("receipt")
        .and_then(|r| r.get("root_b64"))
        .and_then(|v| v.as_str());
    if let Some(rroot) = sd_receipt_root {
        let binds = ["passed", "threshold", "comparator", "suite", "issuer"]
            .iter()
            .all(|f| bundle_payload.get(*f).is_some() && bundle_payload.get(*f) == payload.get(*f))
            && rroot == merkle_root_b64;
        if !binds {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Native bundle verify — the CLI exit-code contract (0 crypto OK · 1 verification
// failure · 2 malformed · 3 policy unmet). This slice covers Ed25519 signature over
// the raw payload, RFC 6962 Merkle inclusion, and relying-party root/tree-size
// authentication. It does NOT yet verify the optional `sd_jwt_vc` block or external
// anchors (documented pending slices) — so it is used only for the cases whose
// deciding check is signature / merkle / root / tree-size / strict-parse.
// Err(..) => malformed (exit 2); Ok(true) => verified (0); Ok(false) => failure (1).
// ---------------------------------------------------------------------------
/// The header fields of a native bundle (SPEC.md §3, §5), exactly the values Python accepts.
const BUNDLE_SCHEMA_V01: &str = "proofbundle/v0.1";
const BUNDLE_SIGNATURE_ALG: &str = "ed25519";
const BUNDLE_MERKLE_HASH_ALG: &str = "sha256-rfc6962";

/// The values of `proofbundle verify --anchor-target` (argparse `choices`, SPEC §7i).
const ANCHOR_TARGETS: [&str; 3] = ["receipt", "preRegistration", "statement"];

/// The closed field sets of a v0.1 bundle (SPEC.md §3, `additionalProperties: false`): mirror of Python
/// `bundle._TOP_KEYS`, `_SIG_KEYS`, `_MERKLE_KEYS` and `_SD_KEYS`, in that order.
const BUNDLE_FELDER: &[&str] = &[
    "schema",
    "payload_b64",
    "signature",
    "merkle",
    "sd_jwt_vc",
    "anchors",
];
const BUNDLE_SIGNATUR_FELDER: &[&str] = &["alg", "public_key_b64", "sig_b64"];
const BUNDLE_MERKLE_FELDER: &[&str] = &[
    "hash_alg",
    "leaf_index",
    "tree_size",
    "inclusion_proof_b64",
    "root_b64",
];
const BUNDLE_SD_FELDER: &[&str] = &["compact", "issuer_public_key_b64"];
/// The `target` of an anchor a v0.1 bundle carries (SPEC §7i, the published JSON Schema): `statement` is
/// for detached decision evidence only, so it is no target here, unlike `ANCHOR_TARGETS` above.
const BUNDLE_ANKER_ZIELE: [&str; 2] = ["receipt", "preRegistration"];

/// The form checks of Python `bundle._verify_bundle` that read no value: an unknown field at the top level,
/// in `signature`, in `merkle` and in `sd_jwt_vc`, and an `anchors` that is no list, an entry that is no
/// object or a `target` other than `receipt` or `preRegistration` (a JSON `null` for `anchors` or
/// `sd_jwt_vc` is no field, as `bundle.get` reads it). Each is `BundleFormatError` in Python, exit 2,
/// wherever Python meets it, after a signature that did not verify as well.
///
/// DEEP GATE D FOR 7.0.0, C700R3-L6-05 (P1, all three jurors P1): this verifier read only the fields it
/// names, so a bundle with any of these forms verified here (exit 0) when its signature and inclusion held,
/// while Python and SPEC §3 refuse it, measured at 2023dcba for five forms. They are read before any
/// cryptography, as the three header fields are (Z381 F2), so every such bundle gets Python's exit. When a
/// bundle carries more than one defect the two verifiers can name a different one first (Python reads
/// `payload_b64` before `signature`); the exit is the same, which is what CROSS_IMPLEMENTATION_REPORT.md
/// promises for `verify-bundle`. A value that is no object is refused where it is read, as in Python.
fn bundle_form_pruefen(b: &serde_json::Value) -> Result<(), String> {
    bundle_fremde_felder(b, BUNDLE_FELDER, "bundle")?;
    if let Some(anker) = b.get("anchors").filter(|v| !v.is_null()) {
        let Some(liste) = anker.as_array() else {
            return Err("field anchors must be a list".into());
        };
        for (i, eintrag) in liste.iter().enumerate() {
            let Some(o) = eintrag.as_object() else {
                return Err(format!("anchors[{i}] must be a JSON object"));
            };
            let ziel = o.get("target");
            if !ziel
                .and_then(|v| v.as_str())
                .is_some_and(|t| BUNDLE_ANKER_ZIELE.contains(&t))
            {
                return Err(format!(
                    "anchors[{i}].target {} is not allowed in a proofbundle/v0.1 bundle \
                     (receipt|preRegistration only; 'statement' is for detached decision evidence)",
                    ziel.map_or_else(|| "None".to_string(), wie_render_safe_zeigt)
                ));
            }
        }
    }
    for (feld, erlaubt) in [
        ("signature", BUNDLE_SIGNATUR_FELDER),
        ("merkle", BUNDLE_MERKLE_FELDER),
    ] {
        if let Some(teil) = b.get(feld) {
            bundle_fremde_felder(teil, erlaubt, feld)?;
        }
    }
    if let Some(sd) = b.get("sd_jwt_vc").filter(|v| !v.is_null()) {
        bundle_fremde_felder(sd, BUNDLE_SD_FELDER, "sd_jwt_vc")?;
    }
    Ok(())
}

/// Mirror of Python `bundle._reject_unknown`, in its words (`render_keys_safe`, see `py_schluesselliste`).
fn bundle_fremde_felder(obj: &serde_json::Value, erlaubt: &[&str], wo: &str) -> Result<(), String> {
    let Some(m) = obj.as_object() else {
        return Ok(());
    };
    let fremd: Vec<&str> = m
        .keys()
        .map(|k| k.as_str())
        .filter(|k| !erlaubt.contains(k))
        .collect();
    if fremd.is_empty() {
        return Ok(());
    }
    Err(format!(
        "unknown field(s) in {wo}: {}",
        py_schluesselliste(&fremd)
    ))
}

fn verify_bundle(
    b: &serde_json::Value,
    expected_root: Option<&str>,
    expected_tree_size: Option<ExpectedTreeSize>,
) -> Result<bool, String> {
    // Z381 F2: the three header fields, read as Python `bundle._verify_bundle` reads them, and BEFORE
    // any cryptography. Python raises on each of them wherever it meets it (exit 2), even after a
    // signature that did not verify, so checking them first gives every bundle the exit Python gives
    // it. Until Z381 this verifier read none of the three: a bundle without `schema`, or one naming
    // `signature.alg` "rsa-pss-sha256" or `merkle.hash_alg` "sha1", was verified as Ed25519 and
    // SHA-256 and passed (exit 0) where Python refuses it (exit 2), measured.
    let schema = b.get("schema");
    if schema.and_then(|v| v.as_str()) != Some(BUNDLE_SCHEMA_V01) {
        return Err(format!(
            "unsupported schema {}, expected '{BUNDLE_SCHEMA_V01}'",
            py_repr(schema)
        ));
    }
    // C700R3-L6-05: the closed field sets and the form of `anchors`, after the schema as in Python and before
    // any cryptography (see `bundle_form_pruefen`).
    bundle_form_pruefen(b)?;
    let payload_b64 = b
        .get("payload_b64")
        .and_then(|v| v.as_str())
        .ok_or("missing payload_b64")?;
    let payload = b64_strict(payload_b64).map_err(|e| format!("payload_b64: {e}"))?;

    let sig = b.get("signature").ok_or("missing signature")?;
    let alg = sig.get("alg");
    if alg.and_then(|v| v.as_str()) != Some(BUNDLE_SIGNATURE_ALG) {
        return Err(format!(
            "signature alg {} not supported in v0.1",
            py_repr(alg)
        ));
    }
    let mk = b.get("merkle").ok_or("missing merkle")?;
    match mk.get("hash_alg") {
        None => {
            return Err("missing field merkle.hash_alg - REQUIRED since v1.6 (SPEC.md §5)".into());
        }
        Some(h) if h.as_str() == Some(BUNDLE_MERKLE_HASH_ALG) => {}
        Some(h) => {
            return Err(format!(
                "merkle hash_alg {} not supported in v0.1",
                py_repr(Some(h))
            ));
        }
    }
    let pub_b64 = sig
        .get("public_key_b64")
        .and_then(|v| v.as_str())
        .ok_or("missing signature.public_key_b64")?;
    let sig_b64 = sig
        .get("sig_b64")
        .and_then(|v| v.as_str())
        .ok_or("missing signature.sig_b64")?;
    // THE ORDER OF bundle.py, AND ITS EXITS. Python decodes the key and then the signature, each as strict
    // base64, before it judges either; a base64 error in either is malformed input (exit 2) whatever the key
    // is. Every defect after decoding is a signature that does not verify (exit 1): a key or a signature of
    // another length, a key that is not a point, and since 6.6.1 a key the trust-anchor rule refuses (SPEC
    // section 4b; until 6.6.0 the bundle's own key kept the bare section 4a profile, and without a pin a
    // forgery under a key of small order, made with no private key, verified for all fourteen 32-byte
    // encodings of the eight points, measured 2026-11-19). This function returned a format error (exit 2)
    // for a key or a signature of another length and for a key that is not a point, and the first version
    // of the 6.6.1 change refused a weak key before decoding the signature, so a weak key beside a signature
    // that is not base64 gave exit 1 where Python gives 2 (review of this change, round r1c; measured with
    // kreis_probe_paritaet.sh).
    let pk = b64_strict(pub_b64)?;
    let sb = b64_strict(sig_b64)?;
    let unterschrieben = match (
        <[u8; 32]>::try_from(pk.as_slice()),
        <[u8; 64]>::try_from(sb.as_slice()),
    ) {
        (Ok(pk_arr), Ok(sa)) => {
            schwaeche_eines_vertrauensankers(&pk_arr).is_none()
                && VerifyingKey::from_bytes(&pk_arr)
                    // ed25519 over the RAW payload bytes (bundle.py: verify_ed25519_pinned(pub, raw_sig, payload)).
                    .map(|vk| ed25519_signatur_gilt(&vk, &payload, &sa))
                    .unwrap_or(false)
        }
        _ => false,
    };
    // THE VERDICT FALLS AT THE END, AS IN bundle.py (review of this change, round r2b; measured with
    // kreis_probe_paritaet_3.sh). Python records a check that does not hold and reads on, so a structural
    // defect after it is malformed input (exit 2) whatever the signature, the inclusion proof, the root or the
    // tree size said. This function returned Ok(false) at the first such check: a bundle with a wrong signature
    // and no `merkle.leaf_index` gave exit 1 here and exit 2 in Python, on 6.6.0 as well, and since 6.6.1 a weak
    // own key with the same defect too (2 and 2 on 6.6.0, 2 and 1 at the first head of this change). Each check
    // now only lowers the verdict, and the structure is read to the end.
    let mut gilt = unterschrieben;

    // WHAT IS READ AFTER A FAILED CHECK IS READ AS bundle.py READS IT (review of this change, round r3b).
    // Since this function reads on after a check that does not hold, every refusal below decides the exit
    // of a bundle whose signature did not verify as well, and there it must be Python's: malformed (exit 2)
    // only where Python raises, a failed check (exit 1) where Python records one. `_require_int` takes any
    // JSON integer, a negative one too, which then fails the inclusion check; this read `as_u64`, so a
    // negative index or size was malformed here, exit 2 where Python gives 1, and with a wrong signature
    // the read-on turned 1 and 1 on 6.6.0 into 1 and 2. A value that is no integer stays malformed.
    let leaf_index = merkle_ganzzahl(mk, "leaf_index")?;
    let tree_size = merkle_ganzzahl(mk, "tree_size")?;
    let proof_list = mk
        .get("inclusion_proof_b64")
        .and_then(|v| v.as_array())
        .ok_or("missing merkle.inclusion_proof_b64")?;
    // The path budget before the decoding, as in bundle.py: a proof of more than `merkle_path` steps is a
    // failed inclusion check, refused before any step is read, whatever the steps hold.
    let ueber_dem_budget = proof_list.len() > BUDGET_MERKLE_PATH;
    let mut proof = Vec::new();
    if !ueber_dem_budget {
        for p in proof_list {
            proof.push(b64_strict(
                p.as_str().ok_or("inclusion proof entry not a string")?,
            )?);
        }
    }
    let root = b64_strict(
        mk.get("root_b64")
            .and_then(|v| v.as_str())
            .ok_or("missing merkle.root_b64")?,
    )?;
    match (ueber_dem_budget, leaf_index, tree_size) {
        (false, Some(li), Some(ts)) => {
            match root_from_inclusion(li, ts, leaf_hash(&payload), &proof) {
                Ok(computed) if computed == root => {}
                _ => gilt = false,
            }
        }
        _ => gilt = false,
    }
    // relying-party root authentication (P0-A): the stated root is not signed, so a supplied
    // expectation must match bit-exactly.
    if let Some(er) = expected_root {
        if root != b64_strict(er)? {
            gilt = false;
        }
    }
    if let Some(ets) = expected_tree_size {
        if tree_size.map(ExpectedTreeSize::Exactly) != Some(ets) {
            gilt = false;
        }
    }
    // optional SD-JWT VC block (issuer authenticity + eval-graft slice; see verify_sdjwt_issuer). Read
    // whatever the checks above said, as Python reads `sd_jwt_vc` after a signature that does not verify.
    // `null` is no block, as `bundle.get("sd_jwt_vc")` reads it (round r3b: it was malformed here).
    if let Some(sd) = b.get("sd_jwt_vc").filter(|v| !v.is_null()) {
        let bundle_payload = strict_parse(&payload).unwrap_or(serde_json::Value::Null);
        let root_b64_str = mk.get("root_b64").and_then(|v| v.as_str()).unwrap_or("");
        if !verify_sdjwt_issuer(sd, &bundle_payload, root_b64_str)? {
            gilt = false;
        }
    }
    Ok(gilt)
}

// WP-A1 anchor trust: a bundle's own `frozen` block header is producer-controlled and is NEVER trusted
// (reported as evidence only). An anchor is CONFIRMED only by relying-party trust material (a supplied
// Bitcoin block header for the attested height) — which this offline CLI does not accept — so under
// `--require-anchor` no anchor confirms and the requirement is unmet (exit 3), exactly like Python's
// _anchor_required_ok=False. This faithfully reproduces the SECURITY DECISION (reject own-frozen); it does
// not parse the OTS binary proof or verify a real block header, which would be needed to CONFIRM a genuine
// RP-supplied anchor (no corpus case exercises that — `--bitcoin-header` is not an allowed verifyArg).
fn anchor_rp_confirmed(_bundle: &serde_json::Value) -> bool {
    false
}

// ---------------------------------------------------------------------------
// Finding 11 (Rust second-verifier parity): the ONE list of subcommands this binary actually
// implements as a read-only cross-implementation CHECK (excludes `coverage-report` itself and the
// pure-utility `content-root` / `merkle-root` / `strict-parse` primitives — those are already
// self-evident from `main`'s usage line). `coverage-report` prints exactly this array as JSON, so
// scripts/rust_parity_gate.py (Python repo) can cross-check a claimed-COVERED registry entry
// against what the binary ACTUALLY exposes, instead of trusting a hand-maintained doc (the failure
// mode CROSS_IMPLEMENTATION_REPORT.md drifted into before this gate existed). Keep this array and
// the `match` arms in `main()` in sync BY HAND — `tests/test_rust_parity_gate.py` on the Python side
// greps main.rs's match arms independently and fails if this array and the real dispatch disagree.
const VERIFY_SUBCOMMANDS: &[&str] = &[
    "verify-dsse",
    "verify-bundle",
    "verify-trust-pack-threshold",
    "verify-relation",
    "verify-relation-statement",
    "verify-scitt-statement-signature",
    "verify-scitt-transparent-statement",
    "verify-scitt-consistency-receipt",
];

// The three key algorithms of a trust pack (Python `trust_pack._KEY_ALGS`) and the raw length of an
// ML-DSA-65 public key (FIPS 204, Python `_KEY_RAW_LEN["mldsa65"]`).
const TRUST_PACK_SCHLUESSEL_ALGS: [&str; 3] = ["ed25519", "mldsa65", "hybrid-ed25519-mldsa65"];
const MLDSA65_SCHLUESSEL_LAENGE: usize = 1952;

/// The parts of one trust-pack key, read as Python's `trust_pack._key_reading` reads them: `publicKey`,
/// and `publicKeyPq` for a `hybrid-ed25519-mldsa65` key only, each only when its base64 decodes to the
/// length of its algorithm (Ed25519 32 bytes, ML-DSA-65 1952 bytes). An absent `alg` is `ed25519`; an
/// `alg` that is not one of the three, or not text, reads as no key. A bare base64 text is a legacy
/// Ed25519 key. `None`: the key cannot be read.
fn schluessel_teile(kv: &serde_json::Value) -> Option<Vec<Vec<u8>>> {
    let (alg, haupt, pq) = match kv {
        serde_json::Value::String(_) => ("ed25519", Some(kv), None),
        serde_json::Value::Object(o) => {
            let alg = match o.get("alg") {
                None => "ed25519",
                Some(serde_json::Value::String(s))
                    if TRUST_PACK_SCHLUESSEL_ALGS.contains(&s.as_str()) =>
                {
                    s.as_str()
                }
                Some(_) => return None,
            };
            let pq = if alg == "hybrid-ed25519-mldsa65" {
                o.get("publicKeyPq")
            } else {
                None
            };
            (alg, o.get("publicKey"), pq)
        }
        _ => return None,
    };
    let laenge = if alg == "mldsa65" {
        MLDSA65_SCHLUESSEL_LAENGE
    } else {
        32
    };
    let haupt = gelesener_teil(haupt, laenge)?;
    if alg != "hybrid-ed25519-mldsa65" {
        return Some(vec![haupt]);
    }
    let pq = gelesener_teil(pq, MLDSA65_SCHLUESSEL_LAENGE)?;
    Some(vec![haupt, pq])
}

/// One part of a key (Python `trust_pack._decoded_leg`): the bytes its base64 text decodes to, only at
/// the length of the part's algorithm. Anything else is no part.
fn gelesener_teil(wert: Option<&serde_json::Value>, laenge: usize) -> Option<Vec<u8>> {
    let roh = b64_strict(wert?.as_str()?).ok()?;
    (roh.len() == laenge).then_some(roh)
}

/// The parts the alias rule compares (Python `_alias_teile` in `validate_trust_pack_predicate`): the
/// parts of a readable key; for a key object that cannot be read, its `publicKey` decoded at whatever
/// length, as 6.6.0 compared it; nothing else.
fn alias_teile(kv: &serde_json::Value) -> Vec<Vec<u8>> {
    if let Some(teile) = schluessel_teile(kv) {
        return teile;
    }
    kv.as_object()
        .and_then(|o| o.get("publicKey"))
        .and_then(|v| v.as_str())
        .and_then(|s| b64_strict(s).ok())
        .map(|roh| vec![roh])
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// trust-pack/v0.1 root-of-trust THRESHOLD verify (Finding 11 first portation, Ed25519 leg only).
// Mirrors proofbundle.trust_pack.verify_trust_pack's `root_threshold_met` computation: count DISTINCT
// non-revoked ROOT KEY MATERIAL (not keyId labels — aliasing must not inflate the threshold, exactly
// like the Python `valid_root: dict[bytes, str]` dedup) with a valid Ed25519 signature over the exact
// DSSE PAE bytes, and require it to be >= the declared threshold.
//
// HONEST SCOPE (No-Overclaim): this slice covers ONLY `alg: "ed25519"` root keys (the default and by
// far the common case). `mldsa65` / `hybrid-ed25519-mldsa65` root keys are NOT implemented here (no
// ML-DSA crate in this binary) — a non-ed25519 root key is SKIPPED (never silently treated as valid,
// never fatal) and surfaced in the printed diagnostic as `skipped_non_ed25519`. It does NOT check
// `not_expired`, `version_monotone`, `prevVersionDigest` chaining, two-stage rotation authorization, or
// full predicate-shape validation — those remain Python-only (see CROSS_IMPLEMENTATION_REPORT.md /
// scripts/rust_parity_gate.py PENDING entries for trust_pack.verify_trust_pack). Three rules of that
// validation hold here over every key of the pack: the form of the key as far as this count and the
// alias rule read it (an object with a `publicKey` of its algorithm's length, a known `alg`, the
// `publicKeyPq` of a hybrid key; C700-L2-03), the trust-anchor rule for an Ed25519 key and the alias
// rule (no key part in two keys, KR-01). The rules for the values the count reads hold as well:
// `revoked` is a list of known keyIds, `roles` is an object with a root role, the root role is an
// object with no field but `keyIds` and `threshold`, it names a non-empty list of known keyIds, and its
// threshold is an integer from 1 to the number of those keyIds that live keyIds can still meet.
// Ok(true)/Ok(false) => threshold met/not met (contributes exit 0/1); Err(..) => malformed (exit 2).
fn verify_trust_pack_threshold(
    envelope: &serde_json::Value,
) -> Result<(bool, u64, u64, u64), String> {
    // Python's order (`trust_pack.verify_trust_pack`): payload, input_bytes, signatures non-empty list,
    // cap, the payloadType pin, then the Statement. The payloadType used to be read first, without a
    // pin, and the PAE built under whatever type the envelope named: a pack signed under
    // `application/vnd.other+json` met its threshold here with exit 0 while Python refused it as a
    // payloadType confusion (measured on both verifiers, with the Codex finding on PR 282).
    let payload_b64 = envelope
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or("envelope has no string payload")?;
    let body = b64_dsse(payload_b64)?;
    if body.len() > BUDGET_INPUT_BYTES {
        return Err(budget_ueberschritten(
            "input_bytes",
            body.len(),
            BUDGET_INPUT_BYTES,
        ));
    }

    // S106: the signature list is judged BEFORE the statement, in Python's order. An empty list used
    // to reach the threshold loop and come out as "threshold not met", where Python reports the
    // envelope malformed.
    let sigs = envelope
        .get("signatures")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty())
        .ok_or(LEERE_SIGNATURLISTE)?;
    // A neighbour of the same class: Python `verify_trust_pack` also caps the envelope's signature
    // list (trust_pack.py, DEFAULT_BUDGET.check "signatures"); otherwise an envelope with a million
    // entries is a million Ed25519 checks.
    if sigs.len() > BUDGET_SIGNATURES {
        return Err(budget_ueberschritten(
            "signatures",
            sigs.len(),
            BUDGET_SIGNATURES,
        ));
    }
    // C700-L3-01, the trust-pack neighbour (mirror of Python `verify_trust_pack`): a list without one
    // entry that carries a string `sig` holds no signature, and the count below would skip it all and
    // report the threshold unmet. It is malformed, in the words `dsse_bestandteile` uses.
    if !sigs
        .iter()
        .any(|s| s.get("sig").and_then(|v| v.as_str()).is_some())
    {
        return Err(KEIN_SIGNATUREINTRAG.to_string());
    }
    // The pin, in Python's words: Python writes the value with a plain `repr()`, which a string
    // mirrors here within the limits `wie_python_zeigt` names (no elision applies to a plain repr).
    let payload_type = envelope.get("payloadType");
    if payload_type.and_then(|v| v.as_str()) != Some(INTOTO_STATEMENT_PAYLOAD_TYPE) {
        let gezeigt = payload_type.map_or_else(|| "None".to_string(), wie_python_zeigt);
        return Err(format!(
            "envelope.payloadType is {gezeigt}, expected '{INTOTO_STATEMENT_PAYLOAD_TYPE}' \
             (payloadType-confusion, fail-closed)"
        ));
    }
    let msg = dsse_pae(INTOTO_STATEMENT_PAYLOAD_TYPE, &body);

    let statement = strict_parse(&body)?;
    // A pack is a Statement: the same oracle as the relation paths, at the place Python's
    // `verify_trust_pack` reads it (`load_statement_strict`, before the predicate). Without it a pack
    // whose `_type` was null, absent or v0.1 met its threshold here and failed in Python (Codex on
    // PR 282, measured on both verifiers).
    if let Some(p) = statement_typ_problem(&statement) {
        return Err(p);
    }
    let predicate = statement
        .get("predicate")
        .ok_or("statement has no predicate")?;
    let keys = predicate
        .get("keys")
        .and_then(|v| v.as_object())
        .ok_or("predicate.keys missing")?;
    // LAUF12-L1 (P0): Python `trust_pack.validate_trust_pack_predicate` weist `keys` UND jede
    // Rolle mit mehr als `witnesses` Eintraegen ab, BEVOR es Schluesselmaterial anfasst. Hier
    // zaehlte niemand — 300 Root-Schluessel bestaetigten eine Schwelle von 2.
    if keys.len() > BUDGET_WITNESSES {
        return Err(budget_ueberschritten(
            "witnesses",
            keys.len(),
            BUDGET_WITNESSES,
        ));
    }
    // Deep gate NORMAL on the Z195 fix, lens 2 (L2-PK-01): Python's `validate_trust_pack_predicate`
    // refuses a pack whose `keys` carries a weak Ed25519 key in ANY role, because a pack is the root of
    // trust and every role's key is an anchor. This slice read only the root role, so a pack with real
    // root signatures and a low-order `decisionMakers` key was `ok=False` in Python and `OK` here.
    // Same bytes, opposite verdicts. The same rule over every key, in Python's words.
    //
    // THE FORM OF EVERY KEY, NOT ONLY ITS STRENGTH (deep gate of 7.0.0, C700-L2-03, P1). The scan
    // skipped a key it could not read: a `publicKey` that is no base64 or not 32 bytes, a key that is
    // no object, an `alg` that is not one of the three. The count below skips the same key, so a pack
    // whose root role names such a key met its threshold with the other keys and exited 0, while
    // Python's `validate_trust_pack_predicate` refused the pack (measured at bba68b11 for a root key
    // whose `publicKey` is no base64 and for one of 31 bytes). Python's per-key rules for the values
    // this verifier reads now refuse here too, in Python's words and in Python's order within a key (Python
    // checks `scheme`, `executorIds` and the allowed fields between `alg` and `publicKey`; with one of those
    // wrong as well, the two name different first errors, and both refuse):
    // the key is an object with a non-empty `publicKey` text, its `alg` is one of the three, its
    // `publicKey` decodes to the length of its algorithm and, at 32 bytes, passes the trust-anchor
    // rule, and a hybrid key carries a `publicKeyPq` of 1952 bytes. Its other fields (`scheme`,
    // `executorIds`, fields not allowed) stay Python-only, as the scope above says.
    for (kid, kv) in keys {
        let k = py_str_repr(kid);
        let Some(o) = kv.as_object().filter(|o| {
            o.get("publicKey")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        }) else {
            return Err(format!(
                "keys[{k}] must be an object with a base64 'publicKey'"
            ));
        };
        let alg = match o.get("alg") {
            None => "ed25519",
            Some(serde_json::Value::String(s))
                if TRUST_PACK_SCHLUESSEL_ALGS.contains(&s.as_str()) =>
            {
                s.as_str()
            }
            Some(v) => {
                return Err(format!(
                    "keys[{k}].alg must be one of ('ed25519', 'mldsa65', \
                     'hybrid-ed25519-mldsa65'), got {}",
                    wie_render_safe_zeigt(v)
                ));
            }
        };
        let (laenge, label) = match alg {
            "mldsa65" => (MLDSA65_SCHLUESSEL_LAENGE, "ML-DSA-65"),
            "hybrid-ed25519-mldsa65" => (32, "Ed25519 (hybrid classical leg)"),
            _ => (32, "Ed25519"),
        };
        let pub_b64 = o
            .get("publicKey")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let Ok(roh) = b64_strict(pub_b64) else {
            return Err(format!("keys[{k}].publicKey is not valid base64"));
        };
        if roh.len() != laenge {
            return Err(format!(
                "keys[{k}].publicKey must be a {laenge}-byte {label} key (got {})",
                roh.len()
            ));
        }
        if let Ok(arr) = <[u8; 32]>::try_from(roh.as_slice()) {
            if let Some(schwaeche) = schwaeche_eines_vertrauensankers(&arr) {
                // The keyId as Python's `repr` writes it, as every other message here (review round 2
                // of the fix): `keys["a'b"]`, not `keys['a'b']`.
                return Err(format!(
                    "keys[{k}].publicKey is a {schwaeche} {label} key \u{2014} {} (fail-closed)",
                    grund_der_schwaeche(schwaeche)
                ));
            }
        }
        if alg == "hybrid-ed25519-mldsa65" {
            let Some(pq) = o
                .get("publicKeyPq")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            else {
                return Err(format!(
                    "keys[{k}].publicKeyPq is required for alg 'hybrid-ed25519-mldsa65'"
                ));
            };
            let Ok(roh_pq) = b64_strict(pq) else {
                return Err(format!("keys[{k}].publicKeyPq is not valid base64"));
            };
            if roh_pq.len() != MLDSA65_SCHLUESSEL_LAENGE {
                return Err(format!(
                    "keys[{k}].publicKeyPq must be a {MLDSA65_SCHLUESSEL_LAENGE}-byte ML-DSA-65 \
                     key (got {})",
                    roh_pq.len()
                ));
            }
        }
    }
    // KR-01, the alias rule of Python's `validate_trust_pack_predicate`: no part of a key, classical or
    // post-quantum, may occur in two keys of a pack, in any role and whether revoked or not. One ML-DSA
    // key named as the PQ part of two hybrid keys, or as an `mldsa65` key and the PQ part of a hybrid,
    // is one signer counted twice, and so are two keyIds over one Ed25519 `publicKey`. Python refuses
    // such a pack; this slice met its threshold with it (measured on 18 November 2026, both for two
    // hybrid keys with one PQ part and for two Ed25519 keys with one `publicKey`). The parts are read as
    // Python's `_alias_teile` reads them, in the order the keys are written, and the first key that
    // shares a part is named in Python's words.
    let mut gesehene_teile: std::collections::HashMap<Vec<u8>, &str> =
        std::collections::HashMap::new();
    for (kid, kv) in keys {
        for teil in alias_teile(kv) {
            match gesehene_teile.get(&teil) {
                Some(erster) if *erster != kid.as_str() => {
                    return Err(format!(
                        "keys[{}] duplicates the key material of keys[{}] (a classical or \
                         post-quantum leg) \u{2014} key aliasing dilutes thresholds (Sybil), fail-closed",
                        py_str_repr(kid),
                        py_str_repr(erster)
                    ));
                }
                Some(_) => {}
                None => {
                    gesehene_teile.insert(teil, kid.as_str());
                }
            }
        }
    }
    // THE ROLE RULES OF PYTHON, FOR THE VALUES THIS COUNT READS (review of 6.6.1, finding
    // PB-661-RUST-TRUSTPACK-SCHWELLE-NULL-01). `revoked` and the `keyIds` and `threshold` of the root
    // role were read here without the rules `validate_trust_pack_predicate` and `_validate_role` apply
    // to them. With a threshold of 0 this count met its threshold with no valid signature at all and
    // exited 0, measured at 6.6.0 and at main; since pull request 544 the literal -0 reads as 0 and
    // did the same. Python refuses such a pack. A list of revoked or root keyIds with a value that is
    // no keyId, a keyId not in `keys`, a threshold above the number of root keyIds, or a root role
    // that can never meet its threshold after revocation also met or failed here where Python refuses
    // the pack. Each rule now refuses as malformed (exit 2), with Python's own text and in Python's
    // order. The other rules of the predicate stay Python-only, as the scope above says.
    let revoked: HashSet<String> = match predicate.get("revoked") {
        None => HashSet::new(),
        Some(v) => {
            let Some(liste) = v.as_array().filter(|a| a.iter().all(|x| x.is_string())) else {
                return Err("revoked must be a list of keyId strings".to_string());
            };
            let mut menge = HashSet::new();
            for x in liste {
                let k = x.as_str().unwrap_or_default();
                if !keys.contains_key(k) {
                    return Err(format!(
                        "revoked keyId {} is not present in keys",
                        py_str_repr(k)
                    ));
                }
                menge.insert(k.to_string());
            }
            menge
        }
    };
    // THE ROOT ROLE ITSELF, BEFORE ITS VALUES (reading of pull request 551 on 21 November 2026). Python
    // refuses `roles` when it is no object or names no root role, and `_validate_role` refuses a role
    // that is no object and names each field other than `keyIds` and `threshold` before it reads these
    // two. This count read `keyIds` and `threshold` out of whatever the root role held: the role
    // `{"keyIds":["r"],"threshold":1,"extra":1}` with a valid signature met its threshold here with
    // exit 0 and Python refused the pack, and with a threshold of 0 beside the field the two named
    // different errors. The fields are read in the order they are written (`preserve_order`), as
    // Python reads them, so the first unknown field is the one Python names first.
    let Some(rollen) = predicate.get("roles") else {
        return Err("predicate.roles.root missing".to_string());
    };
    let root_role = rollen
        .as_object()
        .and_then(|r| r.get("root"))
        .ok_or("roles must be an object that includes a 'root' role")?;
    let Some(root_felder) = root_role.as_object() else {
        return Err("roles.root: must be an object".to_string());
    };
    if let Some(fremd) = root_felder
        .keys()
        .find(|f| f.as_str() != "keyIds" && f.as_str() != "threshold")
    {
        return Err(format!("roles.root: unknown field {}", py_str_repr(fremd)));
    }
    const ROOT_KEYIDS_FORM: &str = "roles.root: keyIds must be a non-empty list of key id strings";
    let root_kids = root_role
        .get("keyIds")
        .and_then(|v| v.as_array())
        .ok_or(ROOT_KEYIDS_FORM)?;
    // Die ROHE Laenge, vor dem Widerruf-Filter — so zaehlt Python (`len(kids)`), und ein Angreifer
    // waehlt die Liste, nicht der Verifizierer.
    if root_kids.len() > BUDGET_WITNESSES {
        return Err(budget_ueberschritten(
            "witnesses",
            root_kids.len(),
            BUDGET_WITNESSES,
        ));
    }
    let mut root_liste: Vec<&str> = Vec::with_capacity(root_kids.len());
    for x in root_kids {
        match x.as_str() {
            Some(k) if !k.is_empty() => root_liste.push(k),
            _ => return Err(ROOT_KEYIDS_FORM.to_string()),
        }
    }
    if root_liste.is_empty() {
        return Err(ROOT_KEYIDS_FORM.to_string());
    }
    for k in &root_liste {
        if !keys.contains_key(*k) {
            return Err(format!(
                "roles.root: keyId {} is not present in keys",
                py_str_repr(k)
            ));
        }
    }
    // `as_u64` gives nothing for a bool, a float, a negative number or a missing value, as Python's
    // `_is_int` refuses them; 0 is an integer and fails the floor.
    let threshold = match root_role.get("threshold").and_then(|v| v.as_u64()) {
        Some(t) if t >= 1 => t,
        _ => return Err("roles.root: threshold must be an integer >= 1".to_string()),
    };
    if threshold > root_liste.len() as u64 {
        return Err(format!(
            "roles.root: threshold ({threshold}) exceeds the number of keyIds ({})",
            root_liste.len()
        ));
    }
    // Python counts the live keyIds as a list, a keyId named twice counts twice.
    let lebend = root_liste.iter().filter(|k| !revoked.contains(**k)).count();
    if (lebend as u64) < threshold {
        return Err(format!(
            "roles.root: threshold ({threshold}) can never be met \u{2014} only {lebend} non-revoked keyIds"
        ));
    }
    let root_ids: HashSet<String> = root_liste
        .iter()
        .filter(|k| !revoked.contains(**k))
        .map(|k| k.to_string())
        .collect();

    let mut valid_root: HashSet<[u8; 32]> = HashSet::new();
    let mut skipped_non_ed25519: u64 = 0;
    for entry in sigs {
        let Some(kid) = entry.get("keyid").and_then(|v| v.as_str()) else {
            continue;
        };
        if !root_ids.contains(kid) {
            continue;
        }
        let Some(kv) = keys.get(kid) else { continue };
        let alg = kv.get("alg").and_then(|v| v.as_str()).unwrap_or("ed25519");
        if alg != "ed25519" {
            skipped_non_ed25519 += 1; // honest scope: mldsa65 / hybrid legs are PENDING, never counted
            continue;
        }
        let Some(pub_b64) = kv.get("publicKey").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(pk_bytes) = b64_strict(pub_b64) else {
            continue;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.as_slice().try_into() else {
            continue;
        };
        if valid_root.contains(&pk_arr) {
            continue; // same key material already counted under a different keyId (aliasing defense)
        }
        // No weak-key check here: the scan over every key above already refused the pack, and a
        // second check in this loop would be code no case can reach (Rust has no caller-supplied
        // previous root, which is what keeps the loop check alive on the Python side). Because every
        // key that gets here passed the rule, distinct bytes are distinct points, and the aliasing
        // defense above counts points.
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            continue;
        };
        let Some(sig_b64) = entry.get("sig").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(sig_bytes) = b64_dsse(sig_b64) else {
            continue;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
            continue;
        };
        if ed25519_signatur_gilt(&vk, &msg, &sig_arr) {
            valid_root.insert(pk_arr);
        }
    }
    let met = (valid_root.len() as u64) >= threshold;
    Ok((met, valid_root.len() as u64, threshold, skipped_non_ed25519))
}

// ===========================================================================
// relation/v0.1 + relation-statement/v0.1 lineage engine (3.5.0 WP-B, Rust parity).
//
// An INDEPENDENT port of proofbundle.relation (validate_relationships /
// verify_relationship_edges / successor_warning / evaluate_relations_policy) and the CLI
// _load_related plumbing. It shares NO canonicalizer/parser code with Python (serde_json +
// serde_jcs + ed25519-dalek only) — the whole point is two independent parsers agreeing on the
// SAME conformance vectors (differential agreement, NOT a correctness proof of either side).
//
// Fail-closed identical to Python: unknown fields/enums, malformed digests, cycles and depth
// violations are errors, never silent passes. lineage/policy NEVER touch the crypto verdict
// (lattice monotonicity): a retracts is a visible declared state, not a crypto kill.
// ===========================================================================
const RELATIONS: &[&str] = &[
    "supersedes",
    "revises",
    "corrects",
    "retracts",
    "renews",
    "derivedFrom",
    "amends",
];
const SUCCESSOR_RELATIONS: &[&str] = &["supersedes", "revises", "corrects"];
const REASON_CODES: &[&str] = &[
    "correction",
    "rerun",
    "data-update",
    "methodology-update",
    "policy-change",
    "withdrawal",
    "other",
];
const CONTENT_ROOT_ALGS: &[&str] = &["jcs-sha256-v1"];
const EDGE_ALLOWED: &[&str] = &[
    "relation",
    "targetReceiptDigest",
    "targetSubjectDigest",
    "reason",
    "reasonCode",
    "declaredAt",
];
const DIGEST_ALLOWED: &[&str] = &["digestAlgorithm", "digest"];
const MAX_CHAIN_DEPTH: u32 = 32;
const MAX_EDGES_PER_RECEIPT: usize = 64;

const LINEAGE_VERIFIED: &str = "VERIFIED";
const LINEAGE_DECLARED_UNRESOLVED: &str = "DECLARED_UNRESOLVED";
const LINEAGE_FAIL: &str = "FAIL";
const LINEAGE_NOT_EVALUATED: &str = "NOT_EVALUATED";

const RELATION_STATEMENT_PREDICATE_TYPE: &str =
    "https://b7n0de.com/proofbundle/predicates/relation-statement/v0.1";

/// Die Praedikattypen, deren Inhalt DIESES Paket liest. Nur fuer sie ist "predicate ist kein
/// Objekt" ein Formfehler; bei einer fremden Attestation waere dieselbe Aussage eine Anmassung.
/// Spiegel von `_EIGENE_PRAEDIKATTYPEN` in `src/proofbundle/cli.py` (deep gate Lauf 8, L4-800-01).
const EIGENE_PRAEDIKATTYPEN: [&str; 3] = [
    "https://b7n0de.com/proofbundle/predicates/decision-receipt/v0.1",
    "https://b7n0de.com/proofbundle/predicates/action-outcome/v0.1",
    RELATION_STATEMENT_PREDICATE_TYPE,
];

/// Traegt ein Statement EINES UNSERER Typen ein `predicate`, das ein positiv falscher Typ ist?
///
/// ENG GEFASST wie auf der Python-Seite: vorhanden, nicht null, und kein Objekt. Ein FEHLENDES
/// und ein NULL-Praedikat bleiben unberuehrt (in-toto v1 erlaubt beides), und eine fremde
/// Attestation wird nicht beurteilt.
fn praedikat_ist_positiv_falsch(stmt: &serde_json::Value) -> bool {
    let ptype = stmt
        .get("predicateType")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !EIGENE_PRAEDIKATTYPEN.contains(&ptype) {
        return false;
    }
    match stmt.get("predicate") {
        None => false,
        Some(v) => !v.is_null() && !v.is_object(),
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_rfc3339_z(s: &str) -> bool {
    // ^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$ — a hand parser (no regex crate).
    let b = s.as_bytes();
    if b.len() < 20 || *b.last().unwrap() != b'Z' {
        return false;
    }
    let digit = |i: usize| b.get(i).map(|c| c.is_ascii_digit()).unwrap_or(false);
    let lit = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && lit(4, b'-')
        && digit(5)
        && digit(6)
        && lit(7, b'-')
        && digit(8)
        && digit(9)
        && lit(10, b'T')
        && digit(11)
        && digit(12)
        && lit(13, b':')
        && digit(14)
        && digit(15)
        && lit(16, b':')
        && digit(17)
        && digit(18))
    {
        return false;
    }
    // position 19 is either 'Z' (len 20) or '.' followed by >=1 digit then 'Z'.
    let form = if b.len() == 20 {
        b[19] == b'Z'
    } else {
        let frac = &b[20..b.len() - 1];
        b[19] == b'.' && !frac.is_empty() && frac.iter().all(|c| c.is_ascii_digit())
    };
    form && is_calendar_instant(b)
}

/// Mirror of `_schema_shapes._is_calendar_instant`: a value of the rfc3339z FORM names a real
/// instant, month 01 to 12, a day that exists in that month and year, hour to 23, minute to 59 and
/// second to 60 (RFC 3339 5.6 and 5.7). Measured 2026-11-03: `2026-13-15T09:05:00Z` passed here
/// while Python refused it, the same bytes with two verdicts. The caller has checked the form, so
/// positions 0..19 hold ASCII digits and separators.
fn is_calendar_instant(b: &[u8]) -> bool {
    let num = |from: usize, to: usize| {
        b[from..to]
            .iter()
            .fold(0u32, |n, c| n * 10 + u32::from(c - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    let (hour, minute, second) = (num(11, 13), num(14, 16), num(17, 19));
    if !(1..=12).contains(&month) {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    (1..=days[(month - 1) as usize]).contains(&day) && hour <= 23 && minute <= 59 && second <= 60
}

fn validate_edge_digest(obj: &serde_json::Value, errors: &mut Vec<String>) {
    let Some(map) = obj.as_object() else {
        errors.push("targetDigest must be an object".into());
        return;
    };
    for k in map.keys() {
        if !DIGEST_ALLOWED.contains(&k.as_str()) {
            errors.push(format!("digest unknown field {k}"));
        }
    }
    match map.get("digestAlgorithm").and_then(|v| v.as_str()) {
        None => errors.push("digestAlgorithm is required (never defaulted)".into()),
        Some(a) if !CONTENT_ROOT_ALGS.contains(&a) => {
            errors.push(format!("digestAlgorithm {a} not registered"))
        }
        _ => {}
    }
    match map.get("digest").and_then(|v| v.as_str()) {
        Some(d) if is_sha256_hex(d) => {}
        _ => errors.push("digest must be 64 lowercase hex chars".into()),
    }
}

/// Mirror of relation.validate_relationships — returns a list of errors (empty == valid).
fn validate_relationships(value: &serde_json::Value) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    let Some(arr) = value.as_array() else {
        return vec!["relationships must be a JSON array of edge objects".into()];
    };
    if arr.is_empty() {
        errors.push("relationships must not be an empty array".into());
    }
    if arr.len() > MAX_EDGES_PER_RECEIPT {
        errors.push(format!("relationships > hard cap {MAX_EDGES_PER_RECEIPT}"));
    }
    for edge in arr {
        let Some(map) = edge.as_object() else {
            errors.push("edge must be a JSON object".into());
            continue;
        };
        for k in map.keys() {
            if !EDGE_ALLOWED.contains(&k.as_str()) {
                errors.push(format!("edge unknown field {k}"));
            }
        }
        for req in ["relation", "targetReceiptDigest"] {
            if !map.contains_key(req) {
                errors.push(format!("edge.{req} is required"));
            }
        }
        if let Some(rel) = map.get("relation") {
            if !rel
                .as_str()
                .map(|s| RELATIONS.contains(&s))
                .unwrap_or(false)
            {
                errors.push("edge.relation not in closed vocabulary".into());
            }
        }
        if let Some(t) = map.get("targetReceiptDigest") {
            validate_edge_digest(t, &mut errors);
        }
        if let Some(t) = map.get("targetSubjectDigest") {
            validate_edge_digest(t, &mut errors);
        }
        if let Some(rc) = map.get("reasonCode") {
            if !rc
                .as_str()
                .map(|s| REASON_CODES.contains(&s))
                .unwrap_or(false)
            {
                errors.push("edge.reasonCode not in vocabulary".into());
            }
        }
        if let Some(reason) = map.get("reason") {
            if !reason.is_string() {
                errors.push("edge.reason must be a string".into());
            }
        }
        if let Some(da) = map.get("declaredAt") {
            if !da.as_str().map(is_rfc3339_z).unwrap_or(false) {
                errors.push("edge.declaredAt must be RFC3339 Z".into());
            }
        }
    }
    errors
}

fn edge_target_hex(edge: &serde_json::Value) -> Option<String> {
    edge.get("targetReceiptDigest")?
        .get("digest")?
        .as_str()
        .map(String::from)
}
fn edge_subject_hex(edge: &serde_json::Value) -> Option<String> {
    edge.get("targetSubjectDigest")?
        .get("digest")?
        .as_str()
        .map(String::from)
}

/// An attached target (mirrors the AttachedTarget mapping from _load_related).
struct TargetInfo {
    verified: bool,
    verified_under: String,
    subject_digest: Option<String>,
    /// The state of the target's actual subject, classified exactly as Python `cli._load_related`
    /// does: "present", "absent", "ambiguous" or "malformed". `subject_digest` is Some only for
    /// "present". Kept so a failing subject pin can NAME its reason (S32): until 2026-09-25 the three
    /// non-present states were one `None`, and the verdict was right while the reason was lost.
    subject_state: &'static str,
    relationships: Option<serde_json::Value>,
    /// Deep gate 2026-09-05, L4-01 (P1): the attached target's SIGNED payload failed the strict parse
    /// (duplicate key / not an object / non-canonical). Mirrors Python `payload_malformed`: a hard FAIL
    /// at any hop, never "verified with no edges".
    payload_malformed: bool,
}

struct EdgeOut {
    relation: Option<String>,
    target_digest: Option<String>,
    resolution: String,
    verified_under: Option<String>,
}

struct LineageResult {
    lineage: String,
    edges: Vec<EdgeOut>,
    superseded_by_attached: Option<String>,
    /// Why an edge failed, in Python's wording and with Python's stable codes (mirror of the
    /// `errors` list of `relation.verify_relationship_edges`: `relation:malformed:<e>` for a
    /// structural error, `relationships[<i>]:<e>` per failing edge). S32: the corpus' `errorContains`
    /// markers were checked on the Python side only, because this verifier printed no reason at all.
    errors: Vec<String>,
}

const CODE_TARGET_MALFORMED_MELDUNG: &str =
    "relation:attached_target_malformed (RELATION_TARGET_MALFORMED): an ATTACHED target's signed \
     payload is not a well-formed statement (present-and-malformed is a hard FAIL at any hop; the \
     same bytes fail standalone)";

/// Mirror of `relation._target_subject_pin_error`: None when the edge declares no subject pin or
/// the resolved target exposes a present, EQUAL subject; otherwise the stable reason, with the same
/// code Python emits. The order is Python's: ambiguous, absent, malformed, mismatch.
fn target_subject_pin_error(edge: &serde_json::Value, target: &TargetInfo) -> Option<String> {
    let declared = edge_subject_hex(edge)?;
    match (target.subject_state, &target.subject_digest) {
        ("ambiguous", _) => Some(
            "relation:target_subject_ambiguous (RELATION_TARGET_SUBJECT_AMBIGUOUS): resolved target \
             exposes multiple subjects; a declared targetSubjectDigest cannot bind an ambiguous subject"
                .into(),
        ),
        ("absent", _) => Some(
            "relation:target_subject_missing (RELATION_TARGET_SUBJECT_MISSING): declared \
             targetSubjectDigest but the resolved target exposes no subject digest"
                .into(),
        ),
        ("present", Some(actual)) if *actual == declared => None,
        ("present", Some(_)) => Some(
            "relation:target_subject_mismatch (RELATION_TARGET_SUBJECT_MISMATCH): declared \
             targetSubjectDigest does not match the resolved target's subject"
                .into(),
        ),
        _ => Some(
            "relation:target_subject_malformed (RELATION_TARGET_SUBJECT_MALFORMED): resolved target \
             subject digest is not a well-formed sha-256"
                .into(),
        ),
    }
}

/// DFS per-path cycle + depth walk (mirror relation._walk_chain). Returns Some(error) on a cycle
/// or depth violation, else None. `proven_safe` memoises subtrees so a diamond DAG is not a cycle.
fn walk_chain(
    start_hex: &str,
    related: &std::collections::HashMap<String, TargetInfo>,
    seen: &HashSet<String>,
    max_depth: u32,
) -> Option<String> {
    let mut proven_safe: HashSet<String> = HashSet::new();
    fn dfs(
        node_hex: &str,
        depth: u32,
        path: &HashSet<String>,
        related: &std::collections::HashMap<String, TargetInfo>,
        proven_safe: &mut HashSet<String>,
        max_depth: u32,
    ) -> Option<String> {
        if depth > max_depth {
            return Some(format!(
                "relation:depth_exceeded: chain deeper than {max_depth}"
            ));
        }
        if path.contains(node_hex) {
            return Some(
                "relation:cycle: attached chain revisits a receipt on its own ancestry path".into(),
            );
        }
        if proven_safe.contains(node_hex) {
            return None;
        }
        // NOT attached -> the path ends honestly beyond the attached horizon (declared-only).
        let Some(node) = related.get(node_hex) else {
            proven_safe.insert(node_hex.to_string());
            return None;
        };
        // ── DISTANCE INVARIANCE OF RELATION GATES (deep-gate finding L4-01, P1) ──────────────
        //
        // Mirrors the Python fix one to one. Every gate the direct-edge arm applies to the
        // receipt's own edge must also apply to every ATTACHED ancestor. Before this, the walk
        // adjudicated ancestor SYNTAX (malformed_ancestor below) and skipped ancestor CRYPTO:
        // a forged receipt placed at hop >= 2 yielded lineage=VERIFIED and safeForAutomation=true,
        // and the distance is attacker-chosen. Measured in BOTH languages on d3401a7; untested in
        // both because every chain test hardcodes verified=true on every ancestor.
        //
        // ASYMMETRY vs Python, stated rather than silently absent: TargetInfo is a typed struct,
        // so the "attached target is not a well-formed object" case cannot arise here — the
        // loader rejects it earlier. Python needs that third gate, Rust does not.
        // L4-01 (deep gate 2026-09-05): the payload gate binds at EVERY hop, exactly like the
        // receipt's own edge — otherwise the hop an attacker inserts is precisely the one nobody checks.
        if node.payload_malformed {
            return Some(format!(
                "relation:ancestor_edge: {CODE_TARGET_MALFORMED_MELDUNG}"
            ));
        }
        if !node.verified {
            return Some(
                "relation:ancestor_verification_failed: an ATTACHED ancestor does not verify \
                 standalone (present-and-wrong is a hard FAIL at any hop, exactly as for the \
                 receipt's own edge)"
                    .into(),
            );
        }
        let Some(nested) = &node.relationships else {
            proven_safe.insert(node_hex.to_string());
            return None;
        };
        if !validate_relationships(nested).is_empty() {
            return Some("relation:malformed_ancestor: attached target carries a malformed relationships block".into());
        }
        let mut next_path = path.clone();
        next_path.insert(node_hex.to_string());
        if let Some(arr) = nested.as_array() {
            // A CYCLE IS ORDER-INDEPENDENT, so it is decided before any descent: once the ancestor
            // gates above exist, an unverified sibling listed BEFORE a back-edge would otherwise
            // mask the cycle, making the reported code depend on the order the issuer wrote the
            // edges in — the same "verdict depends on position" shape, one level down.
            for edge in arr {
                if let Some(nxt) = edge_target_hex(edge) {
                    if next_path.contains(&nxt) {
                        return Some(
                            "relation:cycle: attached chain revisits a receipt on its own ancestry path"
                                .into(),
                        );
                    }
                }
            }
            for edge in arr {
                if let Some(nxt) = edge_target_hex(edge) {
                    // The subject pin binds at EVERY hop, not only on the receipt's own edge.
                    // Same accept path as the direct arm: no declared pin -> optional; declared ->
                    // the resolved target must expose a present, EQUAL actual subject.
                    // S32: the SAME reason as on the receipt's own edge, prefixed with the position
                    // exactly as Python does (`relation:ancestor_edge: <pin error>`). Before, every
                    // non-equal state was reported as a MISMATCH, whatever it was.
                    if let Some(anc) = related.get(&nxt) {
                        if let Some(pin) = target_subject_pin_error(edge, anc) {
                            return Some(format!("relation:ancestor_edge: {pin}"));
                        }
                    }
                    if related.contains_key(&nxt) || next_path.contains(&nxt) {
                        if let Some(err) =
                            dfs(&nxt, depth + 1, &next_path, related, proven_safe, max_depth)
                        {
                            return Some(err);
                        }
                    }
                }
            }
        }
        proven_safe.insert(node_hex.to_string());
        None
    }
    let mut path = seen.clone();
    // dfs treats `path` as the ancestry-in-progress; seed it empty of start but carry seen.
    dfs(
        start_hex,
        1,
        &{
            let mut p = HashSet::new();
            p.extend(path.drain());
            p
        },
        related,
        &mut proven_safe,
        max_depth,
    )
}

/// Mirror of relation.verify_relationship_edges.
fn verify_relationship_edges(
    relationships: Option<&serde_json::Value>,
    related: &std::collections::HashMap<String, TargetInfo>,
    subject_hex: Option<&str>,
) -> LineageResult {
    let Some(rels) = relationships else {
        return LineageResult {
            lineage: LINEAGE_NOT_EVALUATED.into(),
            edges: vec![],
            superseded_by_attached: None,
            errors: vec![],
        };
    };
    let strukturfehler = validate_relationships(rels);
    if !strukturfehler.is_empty() {
        return LineageResult {
            lineage: LINEAGE_FAIL.into(),
            edges: vec![],
            superseded_by_attached: None,
            errors: strukturfehler
                .iter()
                .map(|e| format!("relation:malformed:{e}"))
                .collect(),
        };
    }
    let empty: Vec<serde_json::Value> = Vec::new();
    let arr = rels.as_array().unwrap_or(&empty);
    let mut edges_out: Vec<EdgeOut> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let (mut any_fail, mut any_unresolved, mut any_verified) = (false, false, false);
    for (i, edge) in arr.iter().enumerate() {
        let target_hex = edge_target_hex(edge);
        let mut entry = EdgeOut {
            relation: edge
                .get("relation")
                .and_then(|v| v.as_str())
                .map(String::from),
            target_digest: target_hex.clone(),
            resolution: LINEAGE_DECLARED_UNRESOLVED.into(),
            verified_under: None,
        };
        // The reason an edge fails, named where the verdict is made (S32), in Python's wording.
        let mut grund: Option<String> = None;
        if subject_hex.is_some() && target_hex.as_deref() == subject_hex {
            entry.resolution = LINEAGE_FAIL.into();
            grund = Some("relation:cycle: edge targets the receipt itself".into());
        } else if let Some(th) = &target_hex {
            if let Some(target) = related.get(th) {
                if target.payload_malformed {
                    // L4-01: the target's signed payload is not a well-formed statement — the same bytes
                    // fail standalone, so the edge FAILs here (RELATION_TARGET_MALFORMED), never VERIFIED.
                    entry.resolution = LINEAGE_FAIL.into();
                    grund = Some(CODE_TARGET_MALFORMED_MELDUNG.into());
                } else if !target.verified {
                    entry.resolution = LINEAGE_FAIL.into(); // attached-but-unverified = present-and-wrong
                    grund = Some("relation:target_verification_failed".into());
                } else {
                    let mut seed: HashSet<String> = HashSet::new();
                    if let Some(s) = subject_hex {
                        seed.insert(s.to_string());
                    }
                    if let Some(kette) = walk_chain(th, related, &seed, MAX_CHAIN_DEPTH) {
                        entry.resolution = LINEAGE_FAIL.into();
                        grund = Some(kette);
                    } else {
                        entry.verified_under = Some(target.verified_under.clone());
                        // PB-2026-0717-01 fail-closed: a DECLARED targetSubjectDigest requires a
                        // present, well-formed, EQUAL actual subject; absent, ambiguous, malformed and
                        // unequal all FAIL, each with its own code. No declared pin -> optional.
                        match target_subject_pin_error(edge, target) {
                            None => entry.resolution = LINEAGE_VERIFIED.into(),
                            Some(pin) => {
                                entry.resolution = LINEAGE_FAIL.into();
                                grund = Some(pin);
                            }
                        }
                    }
                }
            }
            // else: target absent -> stays DECLARED_UNRESOLVED
        }
        if let Some(g) = grund {
            errors.push(format!("relationships[{i}]:{g}"));
        }
        match entry.resolution.as_str() {
            LINEAGE_FAIL => any_fail = true,
            LINEAGE_DECLARED_UNRESOLVED => any_unresolved = true,
            LINEAGE_VERIFIED => any_verified = true,
            _ => {}
        }
        edges_out.push(entry);
    }
    let lineage = if any_fail {
        LINEAGE_FAIL
    } else if any_unresolved {
        LINEAGE_DECLARED_UNRESOLVED
    } else if any_verified {
        LINEAGE_VERIFIED
    } else {
        LINEAGE_NOT_EVALUATED
    };
    LineageResult {
        lineage: lineage.into(),
        edges: edges_out,
        superseded_by_attached: None,
        errors,
    }
}

/// Mirror of relation.successor_warning: an attached, verified receipt declaring a successor/retracts
/// edge over `subject_hex`.
///
/// OWNER-ANORDNUNG 2026-09-08 (Karte OA-dccd141d78), deep gate Lauf 5 Fund L4-600-01 (P1). Hier stand
/// `if !nested.is_array() || !validate_relationships(nested).is_empty() { continue; }` — ein STILLES
/// Ueberspringen, wortgleich zur Python-Seite. Ein angehaengtes, standalone verifiziertes Receipt,
/// dessen eigener relationships-Block einen Formfehler traegt, fiel aus der Betrachtung, UND MIT IHM
/// DIE RUECKNAHME, DIE ES DEKLARIERT: superseded_by_attached blieb None, `reject_superseded` fand
/// nichts, safeForAutomation kippte false->true, exit 3->0. Dass Python denselben Fehler machte, ist
/// der Grund, warum das Differential zwischen beiden Sprachen blind war — ein Vergleich zweier
/// gleicher Fehler ist still.
///
/// Ein Receipt OHNE relationships schweigt weiter (es hat nichts erklaert); eines MIT einem
/// unlesbaren Block meldet (es hat etwas erklaert, das dieser Verifizierer nicht auswerten kann).
///
/// ORDNUNGSUNABHAENGIG, und das ist hier keine Kosmetik: `related` ist eine HashMap, deren
/// Iterationsreihenfolge Rust bewusst randomisiert. "Der erste unlesbare" haette je Lauf einen
/// anderen Text ergeben, waehrend Pythons dict die Einfuegereihenfolge behaelt — zwei Sprachen, zwei
/// Antworten, und der Unterschied haette in den Paritaets-Vektoren nach einem Fund ausgesehen, der
/// keiner ist. Beide Seiten waehlen daher den lexikografisch kleinsten Kandidaten. Aus demselben
/// Grund gewinnt eine LESBARE Ruecknahme immer gegen die unlesbare Meldung: sonst koennte ein
/// Vorleger die praezise Aussage durch die unpraezise ersetzen, indem er die Reihenfolge waehlt.
fn successor_warning(
    related: &std::collections::HashMap<String, TargetInfo>,
    subject_hex: Option<&str>,
) -> Option<String> {
    let subject = subject_hex?;
    let mut unlesbar: Option<(String, String)> = None;
    for (other_hex, other) in related {
        // EIN UNLESBARER PAYLOAD IST NICHT DASSELBE WIE EINE UNGUELTIGE SIGNATUR — gespiegelt aus
        // relation.py (Lauf 8, Nachbar-Arm von L4-800-01). `verified` traegt zwei Bedeutungen, und
        // diese Schleife las es fuer die falsche: ein Nachbar mit unlesbarem Payload fiel stumm
        // heraus, MITSAMT der Ruecknahme, die er erklaert. Eine gebrochene Signatur bleibt
        // uebersprungen, ein unlesbarer Payload landet im unlesbar-Zweig.
        if other.payload_malformed {
            let ist_kleiner = match &unlesbar {
                None => true,
                Some((bisher, _)) => other_hex.as_str() < bisher.as_str(),
            };
            if ist_kleiner {
                unlesbar = Some((
                    other_hex.clone(),
                    format!(
                        "relation:malformed_successor (RELATION_MALFORMED_SUCCESSOR): attached \
                         receipt {} carries a signed payload this verifier cannot read; a \
                         retraction or supersession declared in it cannot be evaluated and is \
                         therefore NOT ruled out (fail-closed)",
                        &other_hex[..12.min(other_hex.len())]
                    ),
                ));
            }
            continue;
        }
        if !other.verified {
            continue;
        }
        let Some(nested) = &other.relationships else {
            continue;
        };
        // PARITAET MIT PYTHON, gefunden von einer Gegenlesung ueber genau diesen Fix (08.09.2026).
        // load_related setzt `relationships = Some(r.clone())`, sobald der JSON-Schluessel DA ist —
        // auch bei explizitem `"relationships": null`, denn serde_json liefert dort Some(&Null).
        // Python liest an derselben Stelle `dict.get(...)` und bekommt None, kann also zwischen
        // "Schluessel fehlt" und "Schluessel ist null" gar nicht unterscheiden und schweigt in
        // beiden Faellen. Ohne diese Zeile meldete Rust fuer DIESELBEN Bytes
        // RELATION_MALFORMED_SUCCESSOR, wo Python schweigt.
        //
        // Die Divergenz war vorher da und FOLGENLOS: beide Seiten uebersprangen still, der
        // Unterschied hatte keine Wirkung. Der Fix gegen die stille Ruecknahme hat sie aktiviert,
        // indem er einem der beiden Wege eine Bedeutung gab. Das ist die unangenehme Haelfte von
        // "fix the class": eine schlafende Asymmetrie wird zum Fund, sobald einer der Wege etwas TUT.
        if nested.is_null() {
            continue;
        }
        if !nested.is_array() || !validate_relationships(nested).is_empty() {
            let ist_kleiner = match &unlesbar {
                None => true,
                Some((bisher, _)) => other_hex.as_str() < bisher.as_str(),
            };
            if ist_kleiner {
                unlesbar = Some((
                    other_hex.clone(),
                    format!(
                        "relation:malformed_successor (RELATION_MALFORMED_SUCCESSOR): attached \
                         receipt {} verifies standalone but carries a relationships block this \
                         verifier cannot read; a retraction or supersession declared in it cannot \
                         be evaluated and is therefore NOT ruled out (fail-closed)",
                        &other_hex[..12.min(other_hex.len())]
                    ),
                ));
            }
            continue;
        }
        for edge in nested.as_array().unwrap() {
            let rel = edge.get("relation").and_then(|v| v.as_str());
            if edge_target_hex(edge).as_deref() == Some(subject) {
                if let Some(r) = rel {
                    if SUCCESSOR_RELATIONS.contains(&r) {
                        return Some(format!(
                            "superseded_by_attached: {} declares {r}",
                            &other_hex[..12.min(other_hex.len())]
                        ));
                    }
                    if r == "retracts" {
                        return Some(format!(
                            "retracted_by_attached: {} declares retracts",
                            &other_hex[..12.min(other_hex.len())]
                        ));
                    }
                }
            }
        }
    }
    unlesbar.map(|(_, meldung)| meldung)
}

fn keys_equal(a_b64: &str, b_b64: &str) -> bool {
    let da = base64::engine::general_purpose::STANDARD.decode(a_b64);
    let db = base64::engine::general_purpose::STANDARD.decode(b_b64);
    match (da, db) {
        (Ok(ra), Ok(rb)) => ra.len() == 32 && ra == rb,
        _ => false,
    }
}

struct Violation {
    // The stable policy-verdict code (RELATION_SIGNER_UNAUTHORIZED / RELATION_TARGET_MISMATCH /
    // LINEAGE_REQUIREMENT_FAILED). EMITTED since 2026-09-25 (S32): this comment used to say the field
    // was kept but not printed, because the code-text assertion `errorContains` was the Python side's
    // alone. The corpus read as though it checked both implementations; it checked one.
    code: String,
}

/// Mirror of relation.evaluate_relations_policy (require_relation_resolution / reject_superseded /
/// relation_signer / require_relation_target). successor_key_b64 = the issuer key of the receipt/
/// statement under verification.
fn evaluate_relations_policy(
    relations: &serde_json::Value,
    lineage: &LineageResult,
    successor_key_b64: &str,
) -> Vec<Violation> {
    let mut out: Vec<Violation> = Vec::new();
    let Some(relmap) = relations.as_object() else {
        return out;
    };

    // (1) require_relation_resolution
    if let Some(req) = relmap
        .get("require_relation_resolution")
        .and_then(|v| v.as_array())
    {
        let names: Vec<&str> = req.iter().filter_map(|v| v.as_str()).collect();
        for e in &lineage.edges {
            if let Some(r) = &e.relation {
                if names.contains(&r.as_str()) && e.resolution != LINEAGE_VERIFIED {
                    out.push(Violation {
                        code: "LINEAGE_REQUIREMENT_FAILED".into(),
                    });
                }
            }
        }
    }
    // (2) reject_superseded
    if relmap
        .get("reject_superseded")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && lineage.superseded_by_attached.is_some()
    {
        out.push(Violation {
            code: "LINEAGE_REQUIREMENT_FAILED".into(),
        });
    }
    // (3) relation_signer
    if let Some(signer) = relmap.get("relation_signer").and_then(|v| v.as_object()) {
        for e in &lineage.edges {
            let Some(rel) = &e.relation else { continue };
            let Some(rule) = signer.get(rel).and_then(|v| v.as_object()) else {
                continue;
            };
            match rule.get("mode").and_then(|v| v.as_str()) {
                Some("pinned") => {
                    let keys: Vec<&str> = rule
                        .get("keys")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                        .unwrap_or_default();
                    if !keys.iter().any(|k| keys_equal(successor_key_b64, k)) {
                        out.push(Violation {
                            code: "RELATION_SIGNER_UNAUTHORIZED".into(),
                        });
                    }
                }
                Some("same-key") if e.resolution == LINEAGE_VERIFIED => {
                    // PB-2026-0717-04 fail-closed: a VERIFIED same-key edge REQUIRES a present
                    // verified_under that byte-matches the successor key; a missing/None
                    // verified_under is unauthorized (was a fail-open footgun on the direct
                    // related-API path — before 3.6.1 it produced no violation).
                    match &e.verified_under {
                        Some(vu) if keys_equal(successor_key_b64, vu) => {}
                        _ => out.push(Violation {
                            code: "RELATION_SIGNER_UNAUTHORIZED".into(),
                        }),
                    }
                }
                _ => {}
            }
        }
    }
    // (4) require_relation_target
    if let Some(pin) = relmap
        .get("require_relation_target")
        .and_then(|v| v.as_object())
    {
        for e in &lineage.edges {
            let Some(rel) = &e.relation else { continue };
            let Some(pinned) = pin.get(rel) else { continue };
            let allowed: Vec<String> = match pinned {
                serde_json::Value::Array(a) => a
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect(),
                serde_json::Value::String(s) => vec![s.clone()],
                _ => vec![],
            };
            let td = e.target_digest.clone().unwrap_or_default();
            if !allowed.iter().any(|x| x == &td) {
                out.push(Violation {
                    code: "RELATION_TARGET_MISMATCH".into(),
                });
            }
        }
    }
    out
}

// --- CLI plumbing: load attached targets, key by raw-payload content root (mirror _load_related) ---
fn statement_content_root_hex(payload: &[u8]) -> String {
    // Python statement_content_root = SHA-256 over the EXACT payload bytes (verifier path, never
    // re-canonicalized). We must key targets identically.
    let mut h = Sha256::new();
    h.update(payload);
    hex::encode(h.finalize())
}

fn load_related(
    paths: &[PathBuf],
    related_pubs: &[String],
    main_pub_b64: &str,
    expected_payload_type: &str,
) -> Result<std::collections::HashMap<String, TargetInfo>, String> {
    // ONE READER, ONE PAIRING CHECK, as in Python `cli._load_related` (deep gate 6.6.0 at c71eeb12, lens L6,
    // finding Z11A). Python refuses a `--related-pub` without its `--with-related` target since 6.6.0, in all three
    // verify commands, because a key without a target is checked by nothing. This reader paired keys and targets by
    // position and never looked at a key past the last target, so the same arguments gave exit 0 here and exit 2
    // there. Both relation commands read their targets through this function, so the check stands here once.
    if related_pubs.len() > paths.len() {
        return Err(format!(
            "{} --related-pub given for {} --with-related: each key is paired with the target at its \
             position, and a key without a target is checked by nothing",
            related_pubs.len(),
            paths.len()
        ));
    }
    // Alle gelesenen Kopien je content root; die Zusammenfuehrung passiert NACH der Schleife,
    // damit das Ergebnis nicht von der Lesereihenfolge abhaengt (Fund L4-900-01).
    let mut roh: std::collections::HashMap<String, Vec<TargetInfo>> =
        std::collections::HashMap::new();
    for (i, datei) in paths.iter().enumerate() {
        // The file is read by its raw path; the messages name it as `Path::display` does (the
        // path itself when it is valid UTF-8, as before).
        let path = datei.display();
        let rp = related_pubs
            .get(i)
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty());
        let verify_key_b64 = rp.unwrap_or(main_pub_b64);
        // The per-target key is decoded BEFORE the file, as in Python `_load_related`; text that is
        // not base64 is a usage error in Python's wording. Bytes that decode but are no Ed25519 key
        // are not an error: the target does not verify under them (see `ed25519_schluessel`).
        let verify_key = b64_strict(verify_key_b64).map_err(|e| match rp {
            Some(_) => format!("cannot decode --related-pub for {path}: {e}"),
            None => e,
        })?;
        let env = strict_parse(&read_file(datei))
            .map_err(|e| format!("cannot read --with-related {path}: {e}"))?;
        let payload_b64 = env
            .get("payload")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("cannot read --with-related {path}: related has no payload"))?;
        let body =
            b64_dsse(payload_b64).map_err(|e| format!("cannot read --with-related {path}: {e}"))?;
        let root_hex = statement_content_root_hex(&body);
        // Pin the in-toto payloadType exactly like Python _load_related (cli.py:1241-1242): a related
        // target carrying the WRONG payloadType is attached-but-unverified, never authenticated.
        // S106 at the resolver seam: a STRUCTURAL error of the attached envelope (an empty signature
        // list, an empty payloadType, bad base64, over budget) ends the resolution with a reason, as
        // Python `cli._load_related` does ("cannot read --with-related <path>: <error>", exit 2). Until
        // 2026-09-25 it was folded into `verified = false`, and the edge FAILed as "target verification
        // failed" -- the same exit class for a different reason. A signature that is present and does
        // not verify stays what it was: attached-but-unverified. So does a target checked under key
        // material that is no Ed25519 key (PR 272, Codex round one): only the ENVELOPE's structure
        // ends the resolution, never the key, which Python hands to `verify_ed25519` and gets False.
        let mut verified = match dsse_bestandteile(&env, Some(expected_payload_type))
            .map_err(|e| format!("cannot read --with-related {path}: {e}"))?
        {
            None => false,
            Some((msg, sigs)) => ed25519_schluessel(&verify_key)
                .map(|vk| signatur_passt(&vk, &msg, sigs))
                .unwrap_or(false),
        };
        let mut relationships = None;
        let mut subject_digest = None;
        // Deep gate 2026-09-05, L4-01 (P1): the SAME payload gate as the standalone verify path, mirroring
        // Python `_statement_payload.load_statement_strict`. A target whose signed payload the strict parser
        // refuses (duplicate key), that is not an object, or that is not RFC-8785 canonical is
        // `payload_malformed` — a hard FAIL at any hop, never "verified with no edges". Before this, a
        // failing ancestor hidden behind a duplicate `predicate` key came out lineage=VERIFIED / exit 0 in
        // BOTH implementations, because both loaders swallowed the parse failure at the resolver seam.
        let mut payload_malformed = false;
        let mut subject_state: &'static str = "absent";
        // Z195 (L3-Z195-01): the exact in-toto Statement v1 `_type` is part of that gate, as in Python.
        let parsed = match strict_parse(&body) {
            Ok(v)
                if statement_typ_problem(&v).is_none()
                    && jcs_bytes(&v).map(|c| c == body).unwrap_or(false) =>
            {
                Some(v)
            }
            _ => {
                payload_malformed = true;
                verified = false;
                subject_state = "malformed";
                None
            }
        };
        if let Some(stmt) = parsed {
            // DER SONST-ARM, gespiegelt aus cli.py (deep gate Lauf 8, Fund L4-800-01, P1). `pred.get`
            // liefert auf einem Nicht-Objekt schlicht None, und damit kam ein signiertes, kanonisches
            // Statement mit einer LISTE als `predicate` als "geprueft, keine Kanten" durch — stumm,
            // waehrend dieselben Bytes standalone durchfallen. Ohne diesen Arm bliebe das Differential
            // gegen Python genau fuer diese Klasse blind, denn beide Seiten schwiegen gleich.
            if praedikat_ist_positiv_falsch(&stmt) {
                payload_malformed = true;
                verified = false;
                subject_state = "malformed";
            } else {
                if let Some(pred) = stmt.get("predicate") {
                    if let Some(r) = pred.get("relationships") {
                        relationships = Some(r.clone());
                    }
                }
                // PB-2026-0717-01: only bind an UNAMBIGUOUS, well-formed actual subject, and
                // CLASSIFY the others the way Python `cli._load_related` does (S32): no subject list
                // or an empty one is "absent", more than one is "ambiguous" (never silently take
                // subject[0]), one without a well-formed sha-256 is "malformed". Since 2026-10-17
                // `statement_typ_problem` refuses a target without a usable subject before this point,
                // so "absent" is not reached from here; it stays as the second line, as in Python.
                match stmt.get("subject").and_then(|v| v.as_array()) {
                    None => subject_state = "absent",
                    Some(a) if a.is_empty() => subject_state = "absent",
                    Some(a) if a.len() != 1 => subject_state = "ambiguous",
                    Some(a) => {
                        subject_digest = a[0]
                            .get("digest")
                            .and_then(|d| d.get("sha256"))
                            .and_then(|v| v.as_str())
                            .filter(|s| is_sha256_hex(s))
                            .map(String::from);
                        subject_state = if subject_digest.is_some() {
                            "present"
                        } else {
                            "malformed"
                        };
                    }
                }
            }
        }
        // verified_under = the base64 key the target actually verified under (main pub or --related-pub).
        let verified_under = base64::engine::general_purpose::STANDARD.encode(&verify_key);
        roh.entry(root_hex).or_default().push(TargetInfo {
            verified,
            verified_under,
            subject_digest,
            subject_state,
            relationships,
            payload_malformed,
        });
    }
    // ---- Zusammenfuehrung statt last-wins (deep gate Lauf 9, Fund L4-900-01, P0) ----
    //
    // SPIEGEL zu Python `cli._load_related`. Vorher stand hier `related.insert(root_hex, ...)`
    // direkt in der Schleife, und `HashMap::insert` ist ebenso last-wins wie die Python-Zuweisung.
    // Der Schluessel ist der content root des SIGNIERTEN PAYLOADS, also aus dem angehaengten
    // Material ABGELEITET, und der Wert traegt ein Verifikationsurteil: eine angehaengte Kopie mit
    // verfaelschter Signatur loeschte damit eine gueltige, verifizierte Ruecknahme.
    //
    // BEIDE Implementierungen teilten den Defekt, weshalb das Differential daran STILL blieb — der
    // Grund, warum dieser Spiegel im selben Zug faellt und nicht spaeter.
    //
    // Da `root_hex` genau ueber diesen Payload gebildet wird, sind die Payload-Felder bei einer
    // Kollision identisch. Weichen sie ab, oder gehen die Kopien im Verifikationsurteil
    // auseinander, endet die Aufloesung mit einem Fehler — dasselbe Ergebnis wie Python, wo der
    // Widerspruch ueber `errs` zu exit 2 fuehrt. Ein Duplikat, das widerspricht, ist ein
    // Widerspruch und kein still zu brechender Gleichstand.
    let mut related = std::collections::HashMap::new();
    for (root_hex, kopien) in roh {
        let kurz: String = root_hex.chars().take(12).collect();
        let mut iter = kopien.into_iter();
        let erste = iter
            .next()
            .expect("or_default().push() garantiert mindestens eine Kopie");
        let rest: Vec<TargetInfo> = iter.collect();
        if rest.is_empty() {
            related.insert(root_hex, erste);
            continue;
        }
        let anzahl = rest.len() + 1;
        if rest.iter().any(|k| {
            k.relationships != erste.relationships
                || k.subject_digest != erste.subject_digest
                || k.subject_state != erste.subject_state
                || k.payload_malformed != erste.payload_malformed
        }) {
            return Err(format!(
                "--with-related: {anzahl} attachments share content root {kurz}\u{2026} but disagree                  on payload fields \u{2014} the content root is derived from exactly these bytes, so                  this cannot happen without a broken assumption; refusing to pick one"
            ));
        }
        if rest
            .iter()
            .any(|k| k.verified != erste.verified || k.verified_under != erste.verified_under)
        {
            return Err(format!(
                "--with-related: {anzahl} attachments share content root {kurz}\u{2026} but verify                  differently \u{2014} a duplicate that disagrees is a contradiction, not a tie to be                  broken silently"
            ));
        }
        related.insert(root_hex, erste);
    }
    Ok(related)
}

/// Shared relation verify: returns (exit_code, lineage_state). statement_mode enforces the
/// relation-statement predicateType + exactly-one-edge structure gate.
fn run_verify_relation(
    envelope: &serde_json::Value,
    pub_b64: &str,
    related_paths: &[PathBuf],
    related_pubs: &[String],
    policy: Option<&serde_json::Value>,
    statement_mode: bool,
) -> (i32, String, Vec<String>) {
    // EVERY EXIT NAMES ITS REASON (S32, and the `Err(_)` discards of S108 on this path). The third
    // element is the list the dispatcher prints as `reasons`: Python's wording and stable codes where
    // Python has them, the error text of the failing step where it does not.
    //
    // Z381 F4: what Python reads BEFORE the signature, read here before it too. `decision verify`,
    // `outcome verify` and `relation-statement verify` refuse an empty --pub, decode it and load
    // every --with-related target (with its --related-pub) before they verify anything; each
    // failure is exit 2 even when the signature would fail. This verifier checked the signature
    // first and answered 1 for a key that is no base64 or a target that cannot be read, measured.
    if pub_b64.is_empty() {
        return (
            2,
            "null".into(),
            vec!["--pub <base64 Ed25519 public key> is required".into()],
        );
    }
    if let Err(e) = b64_strict(pub_b64) {
        return (2, "null".into(), vec![format!("--pub: {e}")]);
    }
    let related = match load_related(
        related_paths,
        related_pubs,
        pub_b64,
        INTOTO_STATEMENT_PAYLOAD_TYPE,
    ) {
        Ok(r) => r,
        Err(e) => return (2, "null".into(), vec![e]),
    };

    // An envelope refused before any signature is checked is malformed input (exit 2), as in
    // `proofbundle decision verify`, `outcome verify` and `relation-statement verify` from 7.0.0 on: a
    // payload that does not decode (in neither DSSE alphabet, or without its padding), a payload or
    // payloadType that is absent or no string, a signature list that is empty, absent, no list or
    // over the budget, an envelope that is no object. Python leaves `crypto_ok` None there and ends
    // with 2; this verifier ended with 1, "crypto: ...", measured on all ten forms. The check is the
    // function `verify_dsse` runs first, so the two cannot disagree about which faults these are. A
    // payloadType other than the pinned one is a verdict there (`Ok(None)`), not an error, and stays
    // a verification failure below, as in Python.
    if let Err(e) = dsse_bestandteile(envelope, Some(INTOTO_STATEMENT_PAYLOAD_TYPE)) {
        return (2, "null".into(), vec![format!("envelope: {e}")]);
    }

    // Crypto (exit 1 on failure). Pin the in-toto payloadType (mirror of Python
    // relation_statement.py:189-190 / the decision/outcome verify paths) so a statement/receipt
    // presented under the WRONG payloadType fails crypto here, never authenticated under a foreign type.
    match verify_dsse(envelope, pub_b64, Some(INTOTO_STATEMENT_PAYLOAD_TYPE)) {
        Ok(true) => {}
        Ok(false) => {
            return (
                1,
                "null".into(),
                vec![
                    "crypto: the envelope does not verify under the given key and the in-toto \
                      payloadType"
                        .into(),
                ],
            )
        }
        Err(e) => return (1, "null".into(), vec![format!("crypto: {e}")]),
    }
    let Some(payload_b64) = envelope.get("payload").and_then(|v| v.as_str()) else {
        return (
            2,
            "null".into(),
            vec!["envelope has no string payload".into()],
        );
    };
    let body = match b64_dsse(payload_b64) {
        Ok(b) => b,
        Err(e) => return (2, "null".into(), vec![format!("payload: {e}")]),
    };
    let statement = match strict_parse(&body) {
        Ok(s) => s,
        Err(e) => return (2, "null".into(), vec![format!("payload: {e}")]),
    };
    // Deep gate Z195, L3-Z195-01: an object with the exact in-toto Statement v1 `_type`, in BOTH modes.
    // Python's decision, outcome and relation-statement verifiers refuse anything else before the
    // predicate is read, so lineage stays null and the exit is 2; the same exit and lineage here.
    if let Some(p) = statement_typ_problem(&statement) {
        return (2, "null".into(), vec![format!("payload: {p}")]);
    }
    let predicate = statement.get("predicate");
    let mut reasons: Vec<String> = Vec::new();

    // Structure gate — compute a flag but do NOT early-return: Python computes `lineage` over the
    // exact signed bytes REGARDLESS of a structure error (only after crypto passes), then applies the
    // exit ladder. Mirroring that ordering keeps BOTH the lineage state AND the exit class in sync on
    // every vector (SPEC §3.2). For the statement path structure = predicateType + closed top fields +
    // exactly-one-edge; the decision/outcome path's full predicate-schema validation is Python-only
    // (honestly PARTIAL in the registry) and never the deciding axis of a relation vector.
    let mut structure_ok = true;
    // THE PRIMARY PAYLOAD IS RFC 8785 CANONICAL OR IT FAILS THE STRUCTURE GATE (deep gate 6.6.0 at c3472f6f, L6 Z11,
    // P1). Python's decision, outcome and relation-statement verifiers compare the signed bytes with their JCS form
    // and refuse a payload that is not its own serialization ("payload is not RFC-8785 canonical (hash_binding
    // fail-closed)", structure_ok False, exit 2); this path parsed the primary payload without that comparison, so a
    // signed trailing newline exited 0 here and 2 there. An attached target already had the comparison
    // (`load_related`); the primary statement now has the same one, in both modes. No early return: the lineage is
    // computed over the exact signed bytes as before, and the exit ladder below decides.
    if !jcs_bytes(&statement).map(|c| c == body).unwrap_or(false) {
        structure_ok = false;
        reasons.push("payload is not RFC-8785 canonical (hash_binding fail-closed)".into());
    }
    if statement_mode {
        if statement.get("predicateType").and_then(|v| v.as_str())
            != Some(RELATION_STATEMENT_PREDICATE_TYPE)
        {
            structure_ok = false;
            reasons.push(format!(
                "relation-statement: predicateType is not {RELATION_STATEMENT_PREDICATE_TYPE}"
            ));
        }
        if let Some(pred) = predicate.and_then(|v| v.as_object()) {
            let mut fremd: Vec<&str> = pred
                .keys()
                .map(|k| k.as_str())
                .filter(|k| !["schemaVersion", "statementId", "relationships"].contains(k))
                .collect();
            if !fremd.is_empty() {
                structure_ok = false; // additionalProperties:false, fail-closed
                fremd.sort_unstable();
                reasons.push(format!(
                    "relation-statement: unknown field(s) in predicate: {fremd:?} \
                     (additionalProperties:false, fail-closed)"
                ));
            }
            // THE REQUIRED MEMBERS AND THEIR FORMS, as `validate_relation_statement_predicate` (L6 Z11, P1): a
            // statement without `schemaVersion` exited 0 here and 2 in Python. `relationships` is judged below.
            for req in ["schemaVersion", "statementId"] {
                if !pred.contains_key(req) {
                    structure_ok = false;
                    reasons.push(format!(
                        "relation-statement: missing required field {req:?}"
                    ));
                }
            }
            if let Some(sv) = pred.get("schemaVersion") {
                let passt = sv
                    .as_str()
                    .and_then(|s| s.strip_prefix("0.1."))
                    .is_some_and(|rest| {
                        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                    });
                if !passt {
                    structure_ok = false;
                    reasons.push("relation-statement: schemaVersion must match 0.1.x".into());
                }
            }
            if let Some(sid) = pred.get("statementId") {
                if sid.as_str().is_none_or(|s| s.is_empty()) {
                    structure_ok = false;
                    reasons
                        .push("relation-statement: statementId must be a non-empty string".into());
                }
            }
            match pred.get("relationships").and_then(|v| v.as_array()) {
                Some(a) if a.len() == 1 => {}
                _ => {
                    structure_ok = false;
                    reasons.push(
                        "relation-statement: relationships must be an array of exactly one edge"
                            .into(),
                    );
                }
            }
        } else {
            structure_ok = false;
            reasons.push("relation-statement: predicate is not an object".into());
        }
    }

    let relationships = predicate.and_then(|p| p.get("relationships"));
    let subject_hex = statement_content_root_hex(&body);

    let mut lineage = verify_relationship_edges(relationships, &related, Some(&subject_hex));
    lineage.superseded_by_attached = successor_warning(&related, Some(&subject_hex));
    let lineage_state = lineage.lineage.clone();
    reasons.extend(lineage.errors.iter().cloned());
    if let Some(w) = &lineage.superseded_by_attached {
        // Python reports it as `lineage.supersededByAttached`; a policy may turn it into a blocker.
        reasons.push(w.clone());
    }

    // Exit ladder, mirroring Python order: structure (2) · lineage FAIL (2) · policy (3).
    if !structure_ok {
        return (2, lineage_state, reasons);
    }
    if lineage_state == LINEAGE_FAIL {
        return (2, lineage_state, reasons);
    }
    // B22 on this path too (deep gate 6.6.0 at d8881edc; Codex thread on pull request 519, P1). Python fails the
    // requested lineage check for an attached target that did not verify under its key, also where no edge names it:
    // `decision verify` since B22, `outcome verify` and `relation-statement verify` since the fix of finding Z4, each
    // with `relation:target_verification_failed` and exit 2, and the lineage state itself unchanged. This verifier
    // judged only a target that an edge names, so the same bytes gave exit 0 here and exit 2 there. The structure check
    // that Python also applies to an attached decision, outcome or relation-statement predicate is not mirrored here;
    // CROSS_IMPLEMENTATION_REPORT.md names that difference as R4.
    let unbelegt = related.values().filter(|t| !t.verified).count();
    if unbelegt > 0 {
        reasons.push(format!(
            "relation:target_verification_failed: {unbelegt} attached related target(s) did not verify under \
             their key (fail-closed)"
        ));
        return (2, lineage_state, reasons);
    }

    // Relations policy gate (exit 3 class).
    if let Some(pol) = policy {
        if let Some(relations) = pol.get("relations") {
            if relations.is_object() {
                let succ_key = base64::engine::general_purpose::STANDARD
                    .encode(b64_strict(pub_b64).unwrap_or_default());
                let mut viol = evaluate_relations_policy(relations, &lineage, &succ_key);
                // Standalone self-assertion gate (relation-statement only): reject_retracted /
                // reject_superseded fire on the statement's OWN verified edge.
                if statement_mode {
                    if let Some(e0) = lineage.edges.first() {
                        let resolved = e0.resolution == LINEAGE_VERIFIED;
                        let rel0 = e0.relation.as_deref().unwrap_or("");
                        let relmap = relations.as_object();
                        let flag = |name: &str| {
                            relmap
                                .and_then(|m| m.get(name))
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                        };
                        if resolved && flag("reject_retracted") && rel0 == "retracts" {
                            viol.push(Violation {
                                code: "LINEAGE_REQUIREMENT_FAILED".into(),
                            });
                        }
                        if resolved
                            && flag("reject_superseded")
                            && SUCCESSOR_RELATIONS.contains(&rel0)
                        {
                            viol.push(Violation {
                                code: "LINEAGE_REQUIREMENT_FAILED".into(),
                            });
                        }
                    }
                }
                if !viol.is_empty() {
                    reasons.extend(viol.into_iter().map(|v| v.code));
                    return (3, lineage_state, reasons);
                }
            }
        }
    }
    (0, lineage_state, reasons)
}

/// CLI dispatch for the two relation subcommands: parse
/// `<envelope> <pub_b64> [--with-related P]... [--related-pub B]... [--policy P]`, run the shared
/// engine, print the lineage as a JSON report (so crosscheck.py maps it through the ONE
/// common_vocabulary.label_from_verify) and exit with the 0/1/2/3 contract.
fn dispatch_verify_relation(args: &[OsString], cmd: &str, statement_mode: bool) -> ! {
    // Z381 G1: the words after the subcommand are read as `proofbundle decision verify` and
    // `proofbundle relation-statement verify` read them, with argparse, the key as `--pub B64`
    // (required there). The form this verifier had before, the key as the word right after the
    // envelope (`verify-relation ENV KEY ...`), stays accepted while `--pub` is absent, because
    // the differential (crosscheck.py) and the Python test suite call it so. Python refuses that
    // form, exit 2 ("unrecognized arguments"); the divergence is reported, not hidden.
    let opts = if statement_mode {
        PY_RELATION_STATEMENT_VERIFY
    } else {
        PY_DECISION_VERIFY
    };
    let words = &args[2..];
    let p = py_parse(words, opts);
    let legacy = !p.gesehen("--pub") && matches!(p.positional, Some((0, _))) && p.extras == [1];
    let pub_b64: &str = if legacy {
        text(&words[1], "the public key")
    } else {
        py_rest(&p, words, "envelope");
        match p.werte("--pub").last() {
            Some(w) => w.text("--pub"),
            None => fatal("the following arguments are required: --pub"),
        }
    };
    p.nur_python(
        &["--pub", "--policy", "--with-related", "--related-pub"],
        cmd,
    );
    let (_, path) = p.positional.expect("py_rest refuses a missing envelope");
    let related_paths: Vec<PathBuf> = p
        .werte("--with-related")
        .iter()
        .map(|w| PathBuf::from(w.os()))
        .collect();
    let related_pubs: Vec<String> = p
        .werte("--related-pub")
        .iter()
        .map(|w| w.text("--related-pub").to_string())
        .collect();
    let policy_path: Option<PathBuf> = p.werte("--policy").last().map(|w| PathBuf::from(w.os()));
    let env = match strict_parse(&read_file(path)) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({"lineage": null, "reasons": [format!("envelope: {e}")]})
            );
            exit(2);
        }
    };
    let policy = policy_path.as_ref().map(|p| {
        let pol =
            strict_parse(&read_file(p)).unwrap_or_else(|e| fatal(&format!("bad --policy: {e}")));
        // Lauf 13 (Linse L4, F1, P0): bis hierher wurde die Policy nur GEPARST und dann nach dem
        // hartkodierten Schluessel "relations" befragt — ein Tippfehler ("relatoins") liess Rust die
        // ganze Policy still ignorieren (exit 0), waehrend Python fail-closed exit 2 meldet. Dieselben
        // Bytes, zwei Urteile, Accept gegen Refuse. Die Huelle wird jetzt wie in policy.load_policy
        // geprueft, BEVOR eine Sektion gelesen wird.
        policy_huelle_pruefen(&pol).unwrap_or_else(|e| fatal(&format!("bad --policy: {e}")));
        pol
    });
    let (code, lineage, reasons) = run_verify_relation(
        &env,
        pub_b64,
        &related_paths,
        &related_pubs,
        policy.as_ref(),
        statement_mode,
    );
    // `lineage` stays the one field the common vocabulary reads; `reasons` is new (S32) and says WHY,
    // so the differential can hold a case's `errorContains` against this verifier too.
    let lineage_wert = if lineage == "null" {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(lineage)
    };
    println!(
        "{}",
        serde_json::json!({"lineage": lineage_wert, "reasons": reasons})
    );
    exit(code);
}

fn read_file(path: impl AsRef<Path>) -> Vec<u8> {
    read_file_begrenzt(path.as_ref()).unwrap_or_else(|e| fatal(&e))
}

/// Die Eingabe ist VOR dem vollstaendigen Einlesen begrenzt — an der Eigenschaft, nicht an der Form.
///
/// LAUF11-L1 prueft die Groesse an den METADATEN; LAUF12-L1 (P1, ausgefuehrt) zeigte, dass das an
/// die FORM "regulaere Datei mit bekannter Groesse" bindet: eine FIFO traegt die stat-Groesse 0,
/// passierte die Vorpruefung und wurde mit 12,58 MB vollstaendig materialisiert, bevor `input_bytes`
/// griff; `/dev/zero` haette nie ein Ende geliefert. Python hat fuer denselben Pfad zwei Mechanismen
/// (`cli._open_input`: S_ISREG-Stat-Guard VOR dem Oeffnen, `_read_capped`: der LESEAUFRUF selbst ist
/// gekappt). Beide stehen jetzt auch hier: keine Nicht-Regulaerdatei, und `take(limit + 1)` — mehr als
/// die Schranke plus ein Byte wird nie gelesen, egal was die Metadaten sagen.
///
/// Z381 (F1): the path is a `Path`, not a `&str`. A Unix file name may carry any byte but `/` and
/// NUL, and Python reads such a file. Messages name it through `Path::display`, which for a UTF-8
/// path is the path itself, as before.
fn read_file_begrenzt(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let name = path.display();
    let md = std::fs::metadata(path).map_err(|e| format!("cannot read {name}: {e}"))?;
    if !md.is_file() {
        return Err(format!(
            "cannot read {name}: not a regular file (a FIFO, device or directory is refused before \
             any byte is read)"
        ));
    }
    if md.len() as usize > BUDGET_INPUT_BYTES {
        return Err(budget_ueberschritten(
            "input_bytes",
            md.len() as usize,
            BUDGET_INPUT_BYTES,
        ));
    }
    let f = std::fs::File::open(path).map_err(|e| format!("cannot read {name}: {e}"))?;
    let mut buf: Vec<u8> = Vec::new();
    f.take(BUDGET_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {name}: {e}"))?;
    if buf.len() > BUDGET_INPUT_BYTES {
        return Err(budget_ueberschritten(
            "input_bytes",
            buf.len(),
            BUDGET_INPUT_BYTES,
        ));
    }
    Ok(buf)
}

/// The start of the refusal `read_file_begrenzt` gives past the input budget, as
/// `budget_ueberschritten` writes it for `input_bytes`. Every other refusal of the read starts with
/// "cannot read ", so the two never meet; a test holds this text to `budget_ueberschritten`.
const INPUT_BUDGET_REFUSAL: &str = "verification budget exceeded: input_bytes = ";

/// Why `read_input` read nothing. Past the input budget is a case of its own: a verdict surface whose
/// Python counterpart takes the bytes themselves, of any length, gives the verdict that counterpart
/// gives for bytes that long (Codex, PR 290), where a file that cannot be read at all stays `fatal`.
enum ReadRefusal {
    OverBudget,
    Unreadable(String),
}

/// `read_file_begrenzt` with the refusal past the input budget told apart. The read stays in
/// `read_file_begrenzt`, the one file read of the verifier, which the decision proof of Z381
/// replaces by its boundary (`formal/z381_pruefentscheidung/build.rs`); a second read here would
/// pass that boundary by.
fn read_input(path: &Path) -> Result<Vec<u8>, ReadRefusal> {
    read_file_begrenzt(path).map_err(|m| {
        if m.starts_with(INPUT_BUDGET_REFUSAL) {
            ReadRefusal::OverBudget
        } else {
            ReadRefusal::Unreadable(m)
        }
    })
}

const POLICY_SCHEMA_V01: &str = "proofbundle/trust-policy/v0.1";
const POLICY_SCHEMA_V02: &str = "proofbundle/trust-policy/v0.2";
/// Spiegel von policy._TOP_KEYS — jedes andere Feld auf oberster Ebene ist fail-closed ein Fehler.
const POLICY_TOP_KEYS: &[&str] = &[
    "schema",
    "policy_id",
    "allowed_schema_versions",
    "allowed_issuers",
    "signature",
    "merkle",
    "sd_jwt",
    "status",
    "assurance",
    "decision_receipt",
    "anchors",
    "relations",
    "deploymentReady",
    "requiresIdentityOverlay",
    "valid_until",
    "valid_from",
    "policyPurpose",
    "generatedFromTemplate",
];
/// Spiegel von policy._RELATIONS_KEYS.
const POLICY_RELATIONS_KEYS: &[&str] = &[
    "require_relation_resolution",
    "reject_superseded",
    "reject_retracted",
    "relation_signer",
    "require_relation_target",
];
/// Spiegel von policy._ISSUER_KEYS.
const POLICY_ISSUER_KEYS: &[&str] = &["issuer", "public_key_b64", "kid"];
/// Spiegel der Sektionen, deren HUELLE `policy._huelle_pruefen` prueft, in seiner Reihenfolge, mit
/// den Schluesselmengen `_SIG_KEYS`, `_MERKLE_KEYS`, `_SDJWT_KEYS`, `_STATUS_KEYS`,
/// `_ASSURANCE_KEYS`, `_ANCHORS_KEYS`, `_DECISION_KEYS`. Nur die Huelle: welche Werte darin stehen,
/// prueft dieser Verifizierer nicht (die benannte Luecke).
const POLICY_SEKTIONEN: &[(&str, &[&str])] = &[
    ("signature", &["allowed_algs", "require_expected_signer"]),
    (
        "merkle",
        &[
            "required_hash_alg",
            "require_authenticated_root",
            "trusted_roots",
            "trusted_checkpoints",
        ],
    ),
    (
        "sd_jwt",
        &[
            "require_key_binding_when_cnf_present",
            "expected_aud",
            "require_nonce",
            "max_iat_age_seconds",
            "expected_vct",
            // Nachtrag 32 (the Critical): keep the Rust shape-validator's known keys identical to Python's
            // _SDJWT_KEYS, so a 6.2.0 trust policy carrying the new issuer_key_pin is accepted by both readers
            // (a key one knows and the other rejects would be a Python/Rust divergence). This reader validates
            // policy SHAPE only; it does not evaluate the sd_jwt section, so no pin logic is added here.
            "issuer_key_pin",
        ],
    ),
    (
        "status",
        &["reject_self_issued", "allowed_status_authorities"],
    ),
    (
        "assurance",
        &["minimum_level", "reject_self_attested_without_prereg"],
    ),
    (
        "anchors",
        &[
            "require_anchor",
            "require_anchor_target",
            "allow_pending",
            "trusted_tsa_roots",
            "bitcoin_block_headers",
            "trusted_tsa_policy_oids",
        ],
    ),
    (
        "decision_receipt",
        &[
            "trusted_decision_makers",
            "allowed_decision_types",
            "allowed_verdicts",
            "required_evidence_relations",
            "accepted_predicate_types",
            "require_policy_digest",
            "require_external_anchor",
            "allow_pending",
            "require_audience",
            "require_nonce",
            "require_not_checked",
            "require_decision_change_conditions",
            "require_trace_context",
            "allow_raw_inputs",
        ],
    ),
];
/// Spiegel von policy._CHECKPOINT_KEYS.
const POLICY_CHECKPOINT_KEYS: &[&str] = &[
    "origin",
    "root",
    "treeSize",
    "hashAlg",
    "checkpointSigner",
    "issuedAt",
    "validUntil",
    "signature",
];
/// Spiegel von policy._DECISION_MAKER_KEYS.
const POLICY_DECISION_MAKER_KEYS: &[&str] = &["id", "public_key_b64", "kid"];

/// Spiegel von `policy._reject_unknown`: jedes Feld ausserhalb von `erlaubt` ist ein Fehler, und die
/// Meldung nennt die Felder so, wie Python sie nennt (`render_keys_safe`, siehe `py_schluesselliste`).
fn unbekannte_felder(
    obj: &serde_json::Map<String, serde_json::Value>,
    erlaubt: &[&str],
    wo: &str,
) -> Result<(), String> {
    let fremd: Vec<&str> = obj
        .keys()
        .map(|k| k.as_str())
        .filter(|k| !erlaubt.contains(k))
        .collect();
    if fremd.is_empty() {
        return Ok(());
    }
    Err(format!(
        "unknown field(s) in {wo}: {} (trust policy is fail-closed)",
        py_schluesselliste(&fremd)
    ))
}

/// Spiegel von `policy._huelle_pruefen`: die Huelle auf JEDER Ebene, in Pythons Reihenfolge. Nicht-
/// Objekte werden uebersprungen, ihren Typ meldet die Tiefenpruefung (wie in Python).
fn huelle_pruefen(obj: &serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    unbekannte_felder(obj, POLICY_TOP_KEYS, "trust policy")?;
    if let Some(liste) = obj.get("allowed_issuers").and_then(|v| v.as_array()) {
        for eintrag in liste.iter().filter_map(|e| e.as_object()) {
            unbekannte_felder(eintrag, POLICY_ISSUER_KEYS, "allowed_issuers[]")?;
        }
    }
    for (name, schluessel) in POLICY_SEKTIONEN {
        if let Some(sektion) = obj.get(*name).and_then(|v| v.as_object()) {
            unbekannte_felder(sektion, schluessel, name)?;
        }
    }
    if let Some(mk) = obj.get("merkle").and_then(|v| v.as_object()) {
        if let Some(liste) = mk.get("trusted_checkpoints").and_then(|v| v.as_array()) {
            for (i, eintrag) in liste.iter().enumerate() {
                if let Some(e) = eintrag.as_object() {
                    unbekannte_felder(
                        e,
                        POLICY_CHECKPOINT_KEYS,
                        &format!("merkle.trusted_checkpoints[{i}]"),
                    )?;
                }
            }
        }
    }
    if let Some(dr) = obj.get("decision_receipt").and_then(|v| v.as_object()) {
        if let Some(liste) = dr.get("trusted_decision_makers").and_then(|v| v.as_array()) {
            for eintrag in liste.iter().filter_map(|e| e.as_object()) {
                unbekannte_felder(
                    eintrag,
                    POLICY_DECISION_MAKER_KEYS,
                    "trusted_decision_makers[]",
                )?;
            }
        }
    }
    // `_huelle_relations`: die Sektion selbst, dann JEDE Regel von relation_signer, bevor irgendein
    // Wert gelesen wird (gate run 1 on bb231dbf, lenses A and C, 224-1A-01 / 224-1C-02: this verifier
    // checked a rule's fields inside the per-rule loop, so with two defective rules, or a defective
    // rule and another defective field, the two sides named different defects).
    if let Some(rel) = obj.get("relations").and_then(|v| v.as_object()) {
        unbekannte_felder(rel, POLICY_RELATIONS_KEYS, "relations")?;
        if let Some(rs) = rel.get("relation_signer").and_then(|v| v.as_object()) {
            for (relname, regel) in rs {
                if let Some(r) = regel.as_object() {
                    unbekannte_felder(
                        r,
                        &["mode", "keys"],
                        &format!("relations.relation_signer[{relname}]"),
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// Spiegel der Huellen-Pruefung von `proofbundle.policy.load_policy`: Schema aus der bekannten
/// Menge, kein unbekanntes Feld auf oberster Ebene, `policy_id` nichtleer, `relations` und
/// `decision_receipt` nur unter v0.2, und in `relations` kein unbekanntes Feld. Was Python darueber
/// hinaus je Sektion tief prueft (merkle, sd_jwt, anchors, ...), liest dieser Verifizierer nicht —
/// die Huelle und die Sektion, die er auswertet, muessen aber dasselbe Urteil bekommen.
fn policy_huelle_pruefen(pol: &serde_json::Value) -> Result<(), String> {
    // Python's order in `load_policy`: object, schema, the WHOLE hull (`_huelle_pruefen`), the
    // v0.2-only decision_receipt, policy_id, then (after sections this verifier does not read, the
    // named gap) relations under v0.2 and its values. Gate run 1 on bb231dbf (lens A, 224-1A-01): with
    // two defects, the first version reported whichever came first in ITS order, not in Python's.
    let obj = pol
        .as_object()
        .ok_or("trust policy must be a JSON object")?;
    let schema = obj.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    if schema != POLICY_SCHEMA_V01 && schema != POLICY_SCHEMA_V02 {
        return Err(format!(
            "unsupported trust policy schema {}, expected one of {}",
            py_repr(obj.get("schema")),
            py_liste(&[POLICY_SCHEMA_V01, POLICY_SCHEMA_V02])
        ));
    }
    huelle_pruefen(obj)?;
    if obj.contains_key("decision_receipt") && schema != POLICY_SCHEMA_V02 {
        return Err(format!(
            "decision_receipt section requires schema {POLICY_SCHEMA_V02}"
        ));
    }
    match obj.get("policy_id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => {}
        _ => return Err("trust policy requires a non-empty string policy_id".to_string()),
    }
    if let Some(rel) = obj.get("relations") {
        if schema != POLICY_SCHEMA_V02 {
            return Err(format!(
                "relations section requires schema {POLICY_SCHEMA_V02}"
            ));
        }
        let rel = rel.as_object().ok_or("relations must be a JSON object")?;
        relations_sektion_pruefen(rel)?;
    }
    Ok(())
}

/// Python's `repr` of a `str` (CPython `unicode_repr`): single quotes unless the text holds a single
/// quote and no double quote, `\\`, `\t`, `\n`, `\r` escaped, other control characters as `\xNN`.
/// NAMED LIMIT: Python leaves a non-ASCII character as it is when `str.isprintable` says so, and that
/// follows the Unicode tables; `py_druckbar` is exact for Latin-1 and approximate above it (gate run 1
/// on bb231dbf: 224-1A-02 and 224-1B-02 measured the first version, which wrote `'{s}'` and JSON).
fn py_str_repr(s: &str) -> String {
    let anfuehrung = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(anfuehrung);
    for c in s.chars() {
        let n = c as u32;
        if c == anfuehrung || c == '\\' {
            out.push('\\');
            out.push(c);
        } else if c == '\t' {
            out.push_str("\\t");
        } else if c == '\n' {
            out.push_str("\\n");
        } else if c == '\r' {
            out.push_str("\\r");
        } else if n < 0x20 || n == 0x7f {
            out.push_str(&format!("\\x{n:02x}"));
        } else if n < 0x7f || py_druckbar(c) {
            out.push(c);
        } else if n <= 0xff {
            out.push_str(&format!("\\x{n:02x}"));
        } else if n <= 0xffff {
            out.push_str(&format!("\\u{n:04x}"));
        } else {
            out.push_str(&format!("\\U{n:08x}"));
        }
    }
    out.push(anfuehrung);
    out
}

/// `str.isprintable` for one non-ASCII character: not a control, not a separator, not one of the
/// common format characters. Exact through U+00FF; above it an approximation (see `py_str_repr`).
fn py_druckbar(c: char) -> bool {
    !(c.is_control()
        || c.is_whitespace()
        || matches!(c as u32, 0xad | 0x180e | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2064
            | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb))
}

/// Python's slice start `x[len(x) - j:]` on a sequence of `n` items, negative indices included.
fn py_schnitt_ab(n: usize, start: i64) -> usize {
    let s = if start < 0 { start + n as i64 } else { start };
    s.clamp(0, n as i64) as usize
}

/// `proofbundle.budget.render_safe` for a `str`: `reprlib.Repr.repr_str` with `maxstring = 256`
/// (`_BoundedRepr`). A longer text keeps its first 126 and last 127 characters around `...`.
fn py_render_str(s: &str) -> String {
    const MAXSTRING: usize = 256;
    let zeichen: Vec<char> = s.chars().collect();
    let kopf: String = zeichen.iter().take(MAXSTRING).collect();
    let r = py_str_repr(&kopf);
    if r.chars().count() <= MAXSTRING {
        return r;
    }
    let i = (MAXSTRING - 3) / 2;
    let j = MAXSTRING - 3 - i;
    let n = zeichen.len();
    let kurz: String = zeichen[..i.min(n)]
        .iter()
        .chain(zeichen[py_schnitt_ab(n, n as i64 - j as i64)..].iter())
        .collect();
    let r2: Vec<char> = py_str_repr(&kurz).chars().collect();
    let m = r2.len();
    let links: String = r2[..i.min(m)].iter().collect();
    let rechts: String = r2[py_schnitt_ab(m, m as i64 - j as i64)..].iter().collect();
    format!("{links}...{rechts}")
}

/// What Python prints for `render_keys_safe(keys)`: each key rendered, the renderings sorted, the list
/// shown as Python shows a list of strings (so a key `x` reads `["'x'"]`).
fn py_schluesselliste(keys: &[&str]) -> String {
    let mut gerendert: Vec<String> = keys.iter().map(|k| py_render_str(k)).collect();
    gerendert.sort();
    let teile: Vec<String> = gerendert.iter().map(|g| py_str_repr(g)).collect();
    format!("[{}]", teile.join(", "))
}

/// Python's `repr` of a list of plain strings, so a message reads the same on both sides.
fn py_liste(namen: &[&str]) -> String {
    let teile: Vec<String> = namen.iter().map(|n| py_str_repr(n)).collect();
    format!("[{}]", teile.join(", "))
}

/// Python's `repr` of a JSON value as `policy.load_policy` prints it in a message (`{value!r}`),
/// lists and objects included. NAMED LIMIT: a float in exponent form (`1e20`) prints as serde_json
/// writes it, which is not always Python's `1e+20`.
fn py_repr(v: Option<&serde_json::Value>) -> String {
    match v {
        None | Some(serde_json::Value::Null) => "None".into(),
        Some(serde_json::Value::String(s)) => py_str_repr(s),
        Some(serde_json::Value::Bool(true)) => "True".into(),
        Some(serde_json::Value::Bool(false)) => "False".into(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Array(a)) => {
            let teile: Vec<String> = a.iter().map(|x| py_repr(Some(x))).collect();
            format!("[{}]", teile.join(", "))
        }
        Some(serde_json::Value::Object(m)) => {
            let teile: Vec<String> = m
                .iter()
                .map(|(k, x)| format!("{}: {}", py_str_repr(k), py_repr(Some(x))))
                .collect();
            format!("{{{}}}", teile.join(", "))
        }
    }
}

/// Mirror of Python `policy._validate_pinned_ed25519_pubkey` for a pinned relation-signer key.
fn gepinnter_schluessel_pruefen(b64: &str, ctx: &str) -> Result<(), String> {
    let roh = b64_strict(b64).map_err(|_| format!("{ctx} public_key_b64 is not valid base64"))?;
    let arr: [u8; 32] = roh.as_slice().try_into().map_err(|_| {
        format!(
            "{ctx} public_key_b64 must decode to 32 bytes, got {}",
            roh.len()
        )
    })?;
    // The reason is `grund_der_schwaeche`, the one mirror of `signature.TRUST_ANCHOR_REFUSAL`, in the
    // frame `policy._validate_pinned_ed25519_pubkey` puts around it. The first version wrote its own
    // two sentences here (gate run 1 on bb231dbf, lens C, 224-1C-01).
    match schwaeche_eines_vertrauensankers(&arr) {
        Some(s @ "non-canonical") => Err(format!(
            "{ctx} public_key_b64 is a non-canonical Ed25519 encoding (y >= p) \u{2014} rejected: {}",
            grund_der_schwaeche(s)
        )),
        Some(s @ "mixed-order") => Err(format!(
            "{ctx} public_key_b64 is a mixed-order Ed25519 point \u{2014} rejected: {}, so it cannot be \
             a trusted identity",
            grund_der_schwaeche(s)
        )),
        Some(s @ "non-point") => Err(format!(
            "{ctx} public_key_b64 is no point of the Ed25519 curve \u{2014} rejected: {}, so it cannot be \
             a trusted identity",
            grund_der_schwaeche(s)
        )),
        Some(s) => Err(format!(
            "{ctx} public_key_b64 is a low-order Ed25519 point \u{2014} rejected: {}, so it cannot be \
             a trusted identity",
            grund_der_schwaeche(s)
        )),
        None => Ok(()),
    }
}

/// THE SECTION THIS VERIFIER EVALUATES, judged the way `policy.load_policy` judges it.
///
/// Measured 2026-09-26 on main 1f7a62d2 with the corpus case
/// `relation-signer-cross-issuer-unauthorized` and `relation_signer.supersedes.mode = "bogus"`:
/// Python refused the policy (exit 2, "mode must be one of ['same-key', 'pinned']"), this verifier
/// read the unknown mode as "no rule" and printed `{"lineage":"VERIFIED","reasons":[]}` with exit 0.
/// Same bytes, refuse against accept. The comment above `policy_huelle_pruefen` already said that
/// the hull AND the section this verifier evaluates must get the same verdict; only the hull did.
/// The order and the wording are Python's: require_relation_resolution, the two booleans,
/// relation_signer, require_relation_target.
fn relations_sektion_pruefen(
    rel: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    let namen = py_liste(RELATIONS);
    if let Some(rr) = rel.get("require_relation_resolution") {
        let gut = rr
            .as_array()
            .map(|a| {
                !a.is_empty()
                    && a.iter()
                        .all(|x| x.as_str().map(|s| RELATIONS.contains(&s)).unwrap_or(false))
            })
            .unwrap_or(false);
        if !gut {
            return Err(format!(
                "relations.require_relation_resolution must be a non-empty list of relation names \
                 out of {namen}"
            ));
        }
    }
    for schalter in ["reject_superseded", "reject_retracted"] {
        if let Some(v) = rel.get(schalter) {
            if !v.is_boolean() {
                return Err(format!(
                    "relations.{schalter} must be a boolean (true/false)"
                ));
            }
        }
    }
    if let Some(rs) = rel.get("relation_signer") {
        let rs = rs
            .as_object()
            .ok_or("relations.relation_signer must be a JSON object")?;
        for (relname, regel) in rs {
            if !RELATIONS.contains(&relname.as_str()) {
                return Err(format!(
                    "relations.relation_signer key {} is not a relation name out of {namen}",
                    py_str_repr(relname)
                ));
            }
            let wo = format!("relations.relation_signer[{relname}]");
            // A rule's unknown fields were refused by the hull already (`huelle_pruefen`), as in Python.
            let regel = regel
                .as_object()
                .ok_or_else(|| format!("{wo} must be a JSON object"))?;
            match regel.get("mode").and_then(|v| v.as_str()) {
                Some("same-key") => {
                    if regel.contains_key("keys") {
                        return Err(format!(
                            "{wo} mode 'same-key' takes no 'keys' (fail-closed)"
                        ));
                    }
                }
                Some("pinned") => {
                    let schluessel: Option<Vec<&str>> = regel
                        .get("keys")
                        .and_then(|v| v.as_array())
                        .filter(|a| !a.is_empty())
                        .and_then(|a| a.iter().map(|v| v.as_str()).collect());
                    let Some(schluessel) = schluessel else {
                        return Err(format!(
                            "{wo} mode 'pinned' needs a non-empty 'keys' list of base64 Ed25519 \
                             public keys (empty = vacuous pin, fail-closed)"
                        ));
                    };
                    for k in schluessel {
                        gepinnter_schluessel_pruefen(k, &wo)?;
                    }
                }
                _ => {
                    return Err(format!(
                        "{wo}.mode must be one of ['same-key', 'pinned'] (fail-closed), got {}",
                        py_repr(regel.get("mode"))
                    ));
                }
            }
        }
    }
    if let Some(rt) = rel.get("require_relation_target") {
        let rt = rt
            .as_object()
            .ok_or("relations.require_relation_target must be a JSON object")?;
        for (relname, wurzeln) in rt {
            if !RELATIONS.contains(&relname.as_str()) {
                return Err(format!(
                    "relations.require_relation_target key {} is not a relation name out of {namen}",
                    py_str_repr(relname)
                ));
            }
            let liste: Vec<&serde_json::Value> = match wurzeln {
                serde_json::Value::Array(a) if a.is_empty() => {
                    return Err(format!(
                        "relations.require_relation_target[{relname}] must not be an empty list \
                         (vacuous pin, fail-closed)"
                    ));
                }
                serde_json::Value::Array(a) => a.iter().collect(),
                einzeln => vec![einzeln],
            };
            for w in liste {
                if !w.as_str().map(is_sha256_hex).unwrap_or(false) {
                    return Err(format!(
                        "relations.require_relation_target[{relname}] must be a 64-char lowercase \
                         hex content root (jcs-sha256-v1), or a non-empty list of them"
                    ));
                }
            }
        }
    }
    Ok(())
}

// ===========================================================================
// Z381 (O381-2): THE ARGUMENT GRAMMAR OF THE PYTHON VERIFIER.
//
// `verify-bundle` answers the words after it as `proofbundle verify` answers the same words, and
// `verify-relation` / `verify-relation-statement` as `proofbundle decision verify` /
// `proofbundle relation-statement verify`. Python reads them with argparse (CPython 3.13,
// `allow_abbrev=True`); the rules below are argparse's, read from its source
// (`_parse_optional`, `_get_option_tuples`, `_negative_number_matcher`) and measured against the
// Python verifier case by case (tests/py_grammatik.rs). The option tables name EVERY option of the
// Python command, not only those this verifier reads: whether a word is an option, and whether an
// abbreviation is unique or ambiguous, is decided among all of them.
// ===========================================================================

/// Unicode decimal digits as CPython 3.13 (Unicode 15.1) knows them: the code point of every digit
/// zero, each the start of a run of ten. Generated from `unicodedata.decimal`, and measured equal to
/// what `re`'s `\d` matches (argparse's negative-number rule) and to the digits `int()` reads.
const PY_DEZIMAL_NULLEN: [u32; 68] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66,
    0xDE6, 0xE50, 0xED0, 0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
    0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0, 0x11650,
    0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x11F50, 0x16A60, 0x16AC0,
    0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E950,
    0x1FBF0,
];

fn py_dezimal(c: char) -> Option<u32> {
    let u = c as u32;
    PY_DEZIMAL_NULLEN
        .iter()
        .find(|&&z| u >= z && u < z + 10)
        .map(|&z| u - z)
}

/// What argparse does with an option once it consumes it (Z381 G1).
#[derive(Clone, Copy, Debug, PartialEq)]
enum PyArt {
    /// `-h` / `--help`: prints the help and exits 0
    Hilfe,
    /// `store_true`: takes no value
    Schalter,
    /// `store` / `append`: takes exactly one value
    Wert,
}

/// One option of a Python command, by name and arity.
struct PyOpt {
    name: &'static str,
    art: PyArt,
}

/// `proofbundle verify` (22aa954e), in its declaration order.
const PY_VERIFY: &[PyOpt] = &[
    PyOpt {
        name: "-h",
        art: PyArt::Hilfe,
    },
    PyOpt {
        name: "--help",
        art: PyArt::Hilfe,
    },
    PyOpt {
        name: "--json",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--matrix",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--verbose",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--aud",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--nonce",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--expected-root",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--expected-tree-size",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--trusted-checkpoint",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--checkpoint-vkey",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--expected-origin",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--verification-time",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--policy",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--require-anchor",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--anchor-type",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--anchor-target",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--allow-pending",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--trusted-tsa-root",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--bitcoin-header",
        art: PyArt::Wert,
    },
];

/// `proofbundle decision verify` (22aa954e), in its declaration order.
const PY_DECISION_VERIFY: &[PyOpt] = &[
    PyOpt {
        name: "-h",
        art: PyArt::Hilfe,
    },
    PyOpt {
        name: "--help",
        art: PyArt::Hilfe,
    },
    PyOpt {
        name: "--pub",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--policy",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--json",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--strict",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--aud",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--nonce",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--anchors",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--trusted-tsa-root",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--bitcoin-header",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--with-related",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--related-pub",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--require-derived-subject",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--verification-time",
        art: PyArt::Wert,
    },
];

/// `proofbundle relation-statement verify` (22aa954e), in its declaration order.
const PY_RELATION_STATEMENT_VERIFY: &[PyOpt] = &[
    PyOpt {
        name: "-h",
        art: PyArt::Hilfe,
    },
    PyOpt {
        name: "--help",
        art: PyArt::Hilfe,
    },
    PyOpt {
        name: "--pub",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--json",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--strict",
        art: PyArt::Schalter,
    },
    PyOpt {
        name: "--policy",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--with-related",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--related-pub",
        art: PyArt::Wert,
    },
    PyOpt {
        name: "--require-derived-subject",
        art: PyArt::Schalter,
    },
];

/// One interpretation of an option word: the option's index in the table and its explicit value
/// (after `=`, or after a single-dash option's two characters).
type PyDeutung<'a> = (usize, Option<&'a [u8]>);

/// What argparse makes of one word (`_parse_optional`).
#[derive(Debug, PartialEq)]
enum PyWort<'a> {
    /// an argument: a positional, or the value of the option before it
    Argument,
    /// an option word with every interpretation. More than one: ambiguous. None: no option of
    /// this command, an unrecognized argument.
    Option(Vec<PyDeutung<'a>>),
}

/// argparse's `_negative_number_matcher`, `^-\d+$|^-\d*\.\d+$`, with Python's `\d` and Python's
/// `$`, which also matches before one final newline.
fn py_negative_zahl(w: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(w) else {
        return false; // a byte that is no UTF-8 is a surrogate in Python, never a digit
    };
    let s = s.strip_suffix('\n').unwrap_or(s);
    let Some(rest) = s.strip_prefix('-') else {
        return false;
    };
    let ziffern = |t: &str| t.chars().all(|c| py_dezimal(c).is_some());
    if !rest.is_empty() && ziffern(rest) {
        return true;
    }
    match rest.split_once('.') {
        Some((a, b)) => !b.is_empty() && ziffern(a) && ziffern(b),
        None => false,
    }
}

fn py_wort<'a>(w: &'a [u8], opts: &[PyOpt]) -> PyWort<'a> {
    if w.is_empty() || w[0] != b'-' {
        return PyWort::Argument;
    }
    if let Some(i) = opts.iter().position(|o| o.name.as_bytes() == w) {
        return PyWort::Option(vec![(i, None)]);
    }
    if w.len() == 1 {
        return PyWort::Argument;
    }
    let (vor, nach) = match w.iter().position(|&b| b == b'=') {
        Some(p) => (&w[..p], Some(&w[p + 1..])),
        None => (w, None),
    };
    if nach.is_some() {
        if let Some(i) = opts.iter().position(|o| o.name.as_bytes() == vor) {
            return PyWort::Option(vec![(i, nach)]);
        }
    }
    let mut treffer = Vec::new();
    if w[1] == b'-' {
        for (i, o) in opts.iter().enumerate() {
            if o.name.as_bytes().starts_with(vor) {
                treffer.push((i, nach));
            }
        }
    } else {
        // A single-dash word: its first two characters may name a single-dash option (`-h`) and
        // the rest is that option's argument; otherwise every option starting with the part
        // before `=` is an interpretation. A second character that is no ASCII cannot be part of
        // an option name.
        let kurz: &[u8] = if w[1].is_ascii() { &w[..2] } else { &[] };
        for (i, o) in opts.iter().enumerate() {
            if o.name.as_bytes() == kurz {
                treffer.push((i, Some(&w[2..])));
            } else if o.name.as_bytes().starts_with(vor) {
                treffer.push((i, nach));
            }
        }
    }
    if !treffer.is_empty() {
        return PyWort::Option(treffer);
    }
    if py_negative_zahl(w) || w.contains(&b' ') {
        return PyWort::Argument;
    }
    PyWort::Option(Vec::new())
}

/// One value an option took: the word it stands in and the byte where it starts there (0 for a
/// whole word, past the `=` for `--name=value`).
#[derive(Clone, Copy)]
struct PyWert<'a> {
    wort: &'a OsStr,
    ab: usize,
}

impl<'a> PyWert<'a> {
    fn bytes(&self) -> &'a [u8] {
        &self.wort.as_encoded_bytes()[self.ab..]
    }

    /// The value as an `OsStr`, for a path. The cut is right after an ASCII `=`, so the tail is
    /// a whole `OsStr`; std converts raw bytes only on Unix, elsewhere a tail that is not UTF-8
    /// is refused, exit 2.
    fn os(&self) -> &'a OsStr {
        if self.ab == 0 {
            return self.wort;
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            OsStr::from_bytes(self.bytes())
        }
        #[cfg(not(unix))]
        {
            OsStr::new(
                std::str::from_utf8(self.bytes())
                    .unwrap_or_else(|_| fatal("an option value is not valid UTF-8")),
            )
        }
    }

    fn text(&self, what: &str) -> &'a str {
        std::str::from_utf8(self.bytes()).unwrap_or_else(|_| {
            fatal(&format!(
                "{what} is not valid UTF-8: {}",
                String::from_utf8_lossy(self.bytes())
            ))
        })
    }
}

/// What argparse made of the words after the subcommand, for a command with ONE positional of
/// `nargs=None` (the bundle, the envelope), as all three Python commands here have.
struct PyArgs<'a> {
    opts: &'static [PyOpt],
    /// per option of the table, the values it took in order; a switch takes an empty value
    werte: Vec<Vec<PyWert<'a>>>,
    /// the positional and the index of its word, if one was consumed
    positional: Option<(usize, &'a OsStr)>,
    /// indices of the words argparse could not place ("unrecognized arguments", exit 2)
    extras: Vec<usize>,
}

impl<'a> PyArgs<'a> {
    fn werte(&self, name: &str) -> &[PyWert<'a>] {
        let i = self
            .opts
            .iter()
            .position(|o| o.name == name)
            .expect("an option of the table");
        &self.werte[i]
    }

    fn gesehen(&self, name: &str) -> bool {
        !self.werte(name).is_empty()
    }

    /// Options the Python command reads and this verifier does not: refused, exit 2, so that
    /// no verdict here stands for a check that did not run (6.3.1 line P2-1).
    fn nur_python(&self, gelesen: &[&str], cmd: &str) {
        for (o, w) in self.opts.iter().zip(&self.werte) {
            if !w.is_empty() && !gelesen.contains(&o.name) {
                fatal(&format!(
                    "{cmd}: {} is an option of the Python verifier this verifier does not \
                     implement",
                    o.name
                ));
            }
        }
    }
}

/// Z381 G1: argparse's `_parse_known_args` (CPython 3.13.16, `Lib/argparse.py`, read) over
/// `words`. Every argparse error ends here with exit 2, as it ends Python. A help option ends
/// here too, with exit 2: Python prints the help and exits 0, which is its PASS code; this
/// verifier does not give a PASS for a run that verified nothing.
fn py_parse<'a>(words: &'a [OsString], opts: &'static [PyOpt]) -> PyArgs<'a> {
    let n = words.len();
    // the pattern: 'O' an option word, 'A' an argument, '-' the first `--`, after it only 'A'
    let mut muster = vec![b'A'; n];
    let mut deutungen: Vec<Vec<PyDeutung<'a>>> = vec![Vec::new(); n];
    for (i, w) in words.iter().enumerate() {
        let b = w.as_encoded_bytes();
        if b == b"--" {
            muster[i] = b'-';
            break;
        }
        if let PyWort::Option(d) = py_wort(b, opts) {
            muster[i] = b'O';
            deutungen[i] = d;
        }
    }
    let mut p = PyArgs {
        opts,
        werte: opts.iter().map(|_| Vec::new()).collect(),
        positional: None,
        extras: Vec::new(),
    };
    // the one positional, `(-*A-*)` from `start`; the first `--` is not part of its value
    let positionals = |p: &mut PyArgs<'a>, start: usize| -> usize {
        if p.positional.is_some() {
            return start;
        }
        let mut j = start;
        while j < n && muster[j] == b'-' {
            j += 1;
        }
        if j == n || muster[j] != b'A' {
            return start;
        }
        p.positional = Some((j, words[j].as_os_str()));
        j += 1;
        while j < n && muster[j] == b'-' {
            j += 1;
        }
        j
    };
    let optional = |p: &mut PyArgs<'a>, start: usize| -> usize {
        let d = &deutungen[start];
        if d.len() > 1 {
            fatal(&format!(
                "ambiguous option: {}",
                words[start].to_string_lossy()
            ));
        }
        let Some(&(oi, explizit)) = d.first() else {
            p.extras.push(start);
            return start + 1;
        };
        let wort = words[start].as_os_str();
        match (opts[oi].art, explizit) {
            (PyArt::Hilfe, _) => fatal(&format!(
                "{}: a help request is not a verification (Python prints the help, exit 0)",
                opts[oi].name
            )),
            (PyArt::Schalter, None) => {
                p.werte[oi].push(PyWert { wort, ab: 0 });
                start + 1
            }
            // every switch of the three tables is a double-dash option: a value is "ignored
            // explicit argument"
            (PyArt::Schalter, Some(e)) => fatal(&format!(
                "argument {}: ignored explicit argument '{}'",
                opts[oi].name,
                String::from_utf8_lossy(e)
            )),
            (PyArt::Wert, Some(e)) => {
                p.werte[oi].push(PyWert {
                    wort,
                    ab: wort.as_encoded_bytes().len() - e.len(),
                });
                start + 1
            }
            (PyArt::Wert, None) => {
                if muster.get(start + 1) != Some(&b'A') {
                    fatal(&format!(
                        "argument {}: expected one argument",
                        opts[oi].name
                    ));
                }
                p.werte[oi].push(PyWert {
                    wort: words[start + 1].as_os_str(),
                    ab: 0,
                });
                start + 2
            }
        }
    };
    let mut start = 0;
    if let Some(max) = muster.iter().rposition(|&m| m == b'O') {
        while start <= max {
            let mut naechste = start;
            while muster[naechste] != b'O' {
                naechste += 1;
            }
            if start != naechste {
                let ende = positionals(&mut p, start);
                if ende > start {
                    start = ende;
                    continue;
                }
            }
            if muster[start] != b'O' {
                p.extras.extend(start..naechste);
                start = naechste;
            }
            start = optional(&mut p, start);
        }
    }
    let stop = positionals(&mut p, start);
    p.extras.extend(stop..n);
    p
}

/// "unrecognized arguments", or no positional: argparse's exit 2.
fn py_rest(p: &PyArgs, words: &[OsString], positional: &str) {
    if p.positional.is_none() {
        fatal(&format!(
            "the following arguments are required: {positional}"
        ));
    }
    if !p.extras.is_empty() {
        let w: Vec<_> = p
            .extras
            .iter()
            .map(|&i| words[i].to_string_lossy())
            .collect();
        fatal(&format!("unrecognized arguments: {}", w.join(" ")));
    }
}
/// Unicode whitespace above U+007E as CPython 3.13 knows it (`str.isspace`, measured over every
/// code point): `int()` turns each of these into a space before it parses. Below U+007F it skips
/// only the six ASCII spaces; U+001C..U+001F are `isspace` but refused by `int()`, measured.
const PY_SPACE_ABOVE_ASCII: [u32; 19] = [
    0x85, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
    0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
];

/// CPython's default `sys.get_int_max_str_digits()`: `int()` refuses a decimal string with more
/// digits than this (underscores, sign and whitespace not counted), measured at 4300 and 4301.
const PY_INT_MAX_STR_DIGITS: usize = 4300;

/// The tree size a relying party expects (Z381 G4). Python reads any integer; one below zero or
/// above `u64::MAX` equals no `tree_size` this verifier reads, so the comparison fails (exit 1)
/// where Python's fails, instead of refusing the argument (exit 2) as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedTreeSize {
    Exactly(u64),
    Never,
}

/// Python's `int(s)` for a str in base 10 (`PyLong_FromUnicodeObject`, `PyLong_FromString`,
/// `long_from_string_base` in CPython 3.13); None where it raises ValueError.
fn py_int(s: &str) -> Option<ExpectedTreeSize> {
    // `_PyUnicode_TransformDecimalAndSpaceToASCII`: a character below U+007F stays, whitespace
    // becomes a space, a decimal digit its ASCII digit, anything else makes the string invalid.
    let mut a = Vec::with_capacity(s.len());
    for c in s.chars() {
        let u = c as u32;
        if u < 0x7F {
            a.push(u as u8);
        } else if PY_SPACE_ABOVE_ASCII.contains(&u) {
            a.push(b' ');
        } else {
            a.push(b'0' + py_dezimal(c)? as u8);
        }
    }
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r');
    let mut i = 0;
    while i < a.len() && space(a[i]) {
        i += 1;
    }
    let negative = match a.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    // digits with single underscores between them; no leading or trailing underscore
    let mut digits = Vec::new();
    let mut prev_underscore = false;
    while i < a.len() && (a[i].is_ascii_digit() || a[i] == b'_') {
        if a[i] == b'_' {
            if digits.is_empty() || prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else {
            digits.push(a[i]);
            prev_underscore = false;
        }
        i += 1;
    }
    if digits.is_empty() || prev_underscore || !a[i..].iter().all(|&b| space(b)) {
        return None;
    }
    if digits.len() > PY_INT_MAX_STR_DIGITS {
        return None;
    }
    let first = digits
        .iter()
        .position(|&d| d != b'0')
        .unwrap_or(digits.len());
    let significant = &digits[first..];
    if significant.is_empty() {
        return Some(ExpectedTreeSize::Exactly(0));
    }
    if negative || significant.len() > 20 {
        return Some(ExpectedTreeSize::Never);
    }
    let v = significant
        .iter()
        .fold(0u128, |v, &d| v * 10 + u128::from(d - b'0'));
    Some(u64::try_from(v).map_or(ExpectedTreeSize::Never, ExpectedTreeSize::Exactly))
}

fn fatal(msg: &str) -> ! {
    eprintln!("error: {msg}");
    exit(2);
}

/// Z381 (F1): an argument read as TEXT, i.e. a subcommand, a flag, a key, a number or a root.
///
/// Until Z381 argv came from the standard library's `args()`, which PANICS on an argument that is
/// not valid UTF-8: exit 101 and no verdict (measured: `verify-bundle "ok\xff.json"` gave 101,
/// Python gave 0). Such a text argument is now a usage error, exit 2, which is what Python answers
/// for the same bytes, measured per role: "invalid choice" for the subcommand, "unrecognized
/// arguments" for a flag, "non-ASCII character in base64 field" for a key or a root, "invalid int
/// value" for a tree size. A PATH is never read as text: it stays an `OsStr` up to the file read
/// (`read_file`), so every file Python reads under a name that is not UTF-8 is read here too. A
/// value this verifier skips unread (`--anchor-type`, `--anchor-target`) is not decoded either.
fn text<'a>(arg: &'a OsStr, what: &str) -> &'a str {
    arg.to_str().unwrap_or_else(|| {
        fatal(&format!(
            "{what} is not valid UTF-8: {}",
            arg.to_string_lossy()
        ))
    })
}

fn main() {
    // Z381 (F1): `args_os`, never `args`; see `text`.
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: pb_verify_rs <budget|content-root|verify-dsse|merkle-root|strict-parse|verify-bundle|\
verify-trust-pack-threshold|verify-relation|verify-relation-statement|verify-scitt-statement-signature|\
verify-scitt-transparent-statement|verify-scitt-consistency-receipt|coverage-report> ..."
        );
        exit(2);
    }
    match text(&args[1], "the subcommand") {
        // LAUF11-L1: die Grenzen, die dieser Binary WIRKLICH benutzt. Ein Python-Test vergleicht sie
        // mit DEFAULT_BUDGET — eine Drift zwischen den beiden Verifizierern faellt damit auf,
        // bevor sie zu zwei Urteilen ueber dieselbe Datei wird.
        "budget" => {
            println!("{}", budget_json());
        }
        "content-root" => {
            let path = args
                .get(2)
                .unwrap_or_else(|| fatal("content-root needs a file"));
            let v = strict_parse(&read_file(path)).unwrap_or_else(|e| fatal(&e));
            match content_root_hex(&v) {
                Ok(root) => println!("{root}"),
                Err(e) => fatal(&e),
            }
        }
        "verify-dsse" => {
            let path = args
                .get(2)
                .unwrap_or_else(|| fatal("verify-dsse needs an envelope file"));
            let pk = text(
                args.get(3)
                    .unwrap_or_else(|| fatal("verify-dsse needs a base64 public key")),
                "the public key",
            );
            let v = strict_parse(&read_file(path)).unwrap_or_else(|e| fatal(&e));
            // Generic DSSE primitive: no expected-type pin (the relation paths pin in-toto themselves).
            match verify_dsse(&v, pk, None) {
                Ok(true) => {
                    println!("OK");
                    exit(0);
                }
                Ok(false) => {
                    println!("FAIL");
                    exit(1);
                }
                Err(e) => fatal(&e),
            }
        }
        "merkle-root" => {
            let leaves: Result<Vec<Vec<u8>>, _> = args[2..]
                .iter()
                .map(|a| hex::decode(text(a, "a merkle-root leaf")))
                .collect();
            let leaves = leaves.unwrap_or_else(|e| fatal(&format!("bad leaf hex: {e}")));
            match rfc6962_tree_head(leaves) {
                Ok(root) => println!("{root}"),
                Err(e) => fatal(&e),
            }
        }
        "verify-bundle" => {
            // Z381 G1: the words after the subcommand are read as `proofbundle verify` reads them,
            // with argparse: options before or after the path, unique abbreviations,
            // `--name=value`, `--`. Until Z381 the path had to be the first word and every other
            // word a whole flag of this verifier: `verify-bundle --require-anchor b.json` was a
            // usage error (exit 2) where Python answered 3, measured.
            let words = &args[2..];
            let p = py_parse(words, PY_VERIFY);
            py_rest(&p, words, "bundle");
            p.nur_python(
                &[
                    "--expected-root",
                    "--expected-tree-size",
                    "--require-anchor",
                    "--anchor-type",
                    "--anchor-target",
                    "--allow-pending",
                ],
                "verify-bundle",
            );
            let (_, path) = p.positional.expect("py_rest refuses a missing bundle");
            // `store`: the last value counts, every value is converted (Python converts each
            // one as argparse consumes it)
            let expected_root: Option<String> = p
                .werte("--expected-root")
                .last()
                .map(|w| w.text("--expected-root").to_string());
            // Z381 G4: Python reads the value with `int()`: a sign, Unicode digits, single
            // underscores and surrounding whitespace are an integer, and one that no tree_size can
            // equal (below zero, above u64::MAX) fails the comparison, exit 1. This verifier read
            // it with `u64::from_str` and refused all of them, exit 2, measured.
            let mut expected_tree_size: Option<ExpectedTreeSize> = None;
            for w in p.werte("--expected-tree-size") {
                expected_tree_size =
                    Some(py_int(w.text("--expected-tree-size")).unwrap_or_else(|| {
                        fatal(&format!(
                            "argument --expected-tree-size: invalid int value: {}",
                            String::from_utf8_lossy(w.bytes())
                        ))
                    }));
            }
            // Z381 F5: Python's argparse lets --anchor-target take exactly the three values of
            // `choices` and refuses any other with exit 2; this verifier took any word and
            // answered POLICY_UNMET (3), measured.
            for w in p.werte("--anchor-target") {
                if !ANCHOR_TARGETS.iter().any(|t| w.bytes() == t.as_bytes()) {
                    fatal(&format!(
                        "--anchor-target: invalid choice: {} (choose from {})",
                        String::from_utf8_lossy(w.bytes()),
                        ANCHOR_TARGETS.join(", ")
                    ));
                }
            }
            // --anchor-type / --anchor-target imply --require-anchor (WP-A1). The value of
            // --anchor-type is not read: any type string is a requirement.
            let require_anchor = p.gesehen("--require-anchor")
                || p.gesehen("--anchor-type")
                || p.gesehen("--anchor-target");
            let allow_pending = p.gesehen("--allow-pending");
            // Z381 G3: `--allow-pending` only means something beside an anchor requirement. Python
            // refuses the lone flag, exit 2, before it reads the bundle (`cli._cmd_verify`); this
            // verifier skipped it and answered the verdict of the bundle, 0 where Python says 2.
            if allow_pending && !require_anchor {
                fatal(
                    "--allow-pending only applies together with --require-anchor / --anchor-type \
                     / --anchor-target",
                );
            }
            // Z381 F4: Python decodes --expected-root inside `verify_bundle` and raises on a value
            // that is no base64 (exit 2), whatever the signature says; this verifier compared it
            // only after the signature and answered 1 when the signature failed, measured.
            if let Some(er) = &expected_root {
                if let Err(e) = b64_strict(er) {
                    fatal(&format!(
                        "field expected_root_b64 is not valid base64 ({e})"
                    ));
                }
            }
            // strict parse first: a duplicate JSON key / malformed bundle is exit 2 (malformed).
            // S108: every MALFORMED names its reason; the prefix and the exit class stay.
            let v = match strict_parse(&read_file(path)) {
                Ok(v) => v,
                Err(e) => {
                    println!("MALFORMED: {e}");
                    exit(2);
                }
            };
            match verify_bundle(&v, expected_root.as_deref(), expected_tree_size) {
                Ok(true) => {
                    // relying-party --require-anchor gate layered over the crypto result (exit 3 policy unmet).
                    if require_anchor && !anchor_rp_confirmed(&v) {
                        println!("POLICY_UNMET");
                        exit(3);
                    }
                    println!("OK");
                    exit(0);
                }
                Ok(false) => {
                    println!("FAIL");
                    exit(1);
                }
                Err(e) => {
                    println!("MALFORMED: {e}");
                    exit(2);
                }
            }
        }
        "strict-parse" => {
            let path = args
                .get(2)
                .unwrap_or_else(|| fatal("strict-parse needs a file"));
            match strict_parse(&read_file(path)) {
                Ok(_) => {
                    println!("OK");
                    exit(0);
                }
                Err(e) => {
                    println!("REJECT: {e}");
                    exit(1);
                }
            }
        }
        "verify-trust-pack-threshold" => {
            let path = args
                .get(2)
                .unwrap_or_else(|| fatal("verify-trust-pack-threshold needs an envelope file"));
            let v = match strict_parse(&read_file(path)) {
                Ok(v) => v,
                Err(e) => {
                    println!("MALFORMED: {e}");
                    exit(2);
                }
            };
            match verify_trust_pack_threshold(&v) {
                // LAUF12-L4: der GRUND einer Ablehnung gehoert in die Ausgabe, sonst kann kein
                // Kreuzvergleich "beide lehnen ab" von "beide lehnen aus demselben Grund ab"
                // unterscheiden. Praefix und Exit-Klasse bleiben.
                Err(e) => {
                    println!("MALFORMED: {e}");
                    exit(2);
                }
                Ok((true, signers, threshold, skipped)) => {
                    println!(
                        "OK root_threshold_met=true signers={signers} threshold={threshold} skipped_non_ed25519={skipped}"
                    );
                    exit(0);
                }
                Ok((false, signers, threshold, skipped)) => {
                    println!(
                        "FAIL root_threshold_met=false signers={signers} threshold={threshold} skipped_non_ed25519={skipped}"
                    );
                    exit(1);
                }
            }
        }
        // scitt-ccf/v1 (ADR 0009): `proofbundle.scitt_ccf.verify_statement_signature`. The status and
        // the verdict are printed as Python returns them; the exit code is 0 for `confirmed`, 1 for
        // `statement_signature_invalid` and 3 for a status that is no verdict about the signature.
        "verify-scitt-statement-signature" => {
            let path = args.get(2).unwrap_or_else(|| {
                fatal("verify-scitt-statement-signature needs a statement file")
            });
            let keys: Vec<&str> = args[3..].iter().map(|a| text(a, "a key")).collect();
            // Python reads bytes past the input budget as `malformed` (the profile reads at most
            // MAX_STATEMENT_BYTES); so does this subcommand, where it used to end in `fatal`, exit 2.
            let (status, valid) = match read_input(Path::new(path)) {
                Ok(data) => scitt::verify_statement_signature(&data, &keys),
                Err(ReadRefusal::OverBudget) => (scitt::MALFORMED, None),
                Err(ReadRefusal::Unreadable(m)) => fatal(&m),
            };
            let shown = match valid {
                Some(true) => "true",
                Some(false) => "false",
                None => "none",
            };
            println!("{status} {shown}");
            exit(match status {
                scitt::CONFIRMED => 0,
                scitt::INVALID => 1,
                _ => 3,
            });
        }
        "verify-scitt-transparent-statement" => {
            let usage =
                "verify-scitt-transparent-statement needs a statement file and a canonical root";
            let path = args.get(2).unwrap_or_else(|| fatal(usage));
            let root = hex::decode(text(
                args.get(3).unwrap_or_else(|| fatal(usage)),
                "the canonical root",
            ))
            .unwrap_or_else(|e| fatal(&format!("the canonical root is not hex: {e}")));
            // Relying-party trust as JSON: {"scitt_statement_keys": [...], "scitt_ccf_services":
            // {"<issuer>": [...]}}, each key SubjectPublicKeyInfo DER as hex or {"spki", "kid"}.
            let trust = match args.get(4) {
                Some(p) => strict_parse(&read_file(p))
                    .unwrap_or_else(|e| fatal(&format!("bad relying-party trust: {e}"))),
                None => serde_json::Value::Null,
            };
            // As for the statement signature: bytes past the input budget are `malformed`, as the
            // Python reader reads them, and only a file that cannot be read at all is `fatal`.
            let check = match read_input(Path::new(path)) {
                Ok(data) => scitt_transparent::verify_transparent_statement(&data, &root, &trust),
                Err(ReadRefusal::OverBudget) => {
                    scitt_transparent::TransparentStatementCheck::malformed()
                }
                Err(ReadRefusal::Unreadable(m)) => fatal(&m),
            };
            println!("{}", check.to_json());
            exit(check.exit_class());
        }
        "verify-scitt-consistency-receipt" => {
            let usage = "verify-scitt-consistency-receipt needs a receipt file, an older root and \
                         the issuer of the receipt that root came from";
            let path = args.get(2).unwrap_or_else(|| fatal(usage));
            let older_root = hex::decode(text(
                args.get(3).unwrap_or_else(|| fatal(usage)),
                "the older root",
            ))
            .unwrap_or_else(|e| fatal(&format!("the older root is not hex: {e}")));
            let older_issuer = text(
                args.get(4).unwrap_or_else(|| fatal(usage)),
                "the older issuer",
            );
            // Relying-party trust as JSON: {"scitt_ccf_services": {"<issuer>": [...]}}, each key
            // SubjectPublicKeyInfo DER as hex or {"spki", "kid"}.
            let trust = match args.get(5) {
                Some(p) => strict_parse(&read_file(p))
                    .unwrap_or_else(|e| fatal(&format!("bad relying-party trust: {e}"))),
                None => serde_json::Value::Null,
            };
            // As for the statements: bytes past the input budget are `malformed`, as the Python
            // reader reads them, and only a file that cannot be read at all is `fatal`.
            let check = match read_input(Path::new(path)) {
                Ok(data) => scitt_consistency::verify_consistency_receipt(
                    &data,
                    &older_root,
                    older_issuer,
                    &trust,
                ),
                Err(ReadRefusal::OverBudget) => scitt_consistency::ConsistencyCheck::malformed(),
                Err(ReadRefusal::Unreadable(m)) => fatal(&m),
            };
            println!("{}", check.to_json());
            exit(check.exit_class());
        }
        "coverage-report" => {
            // Self-declared, single source of truth (see VERIFY_SUBCOMMANDS doc comment above) — the
            // Python-side gate (scripts/rust_parity_gate.py) diffs this against main.rs's own match arms
            // AND against its registry, so a hand-edited drift in either direction is caught, not assumed.
            let list = VERIFY_SUBCOMMANDS
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "{{\"schema\":\"pb_verify_rs.coverage_report.v1\",\"binary\":\"pb_verify_rs\",\"verify_subcommands\":[{list}]}}"
            );
            exit(0);
        }
        // Two SEPARATE match arms (not a `|` pattern) so scripts/rust_parity_gate.py's match-arm
        // regex sees each subcommand as its own `"name" =>` dispatch. Both delegate to the shared
        // relation engine; the only difference is statement_mode.
        "verify-relation" => dispatch_verify_relation(&args, "verify-relation", false),
        "verify-relation-statement" => {
            dispatch_verify_relation(&args, "verify-relation-statement", true)
        }
        other => fatal(&format!("unknown subcommand: {other}")),
    }
}

// ===========================================================================
// TESTS IM VERIFIZIERER SELBST (LAUF11-L1).
//
// Deep Gate Lauf 11 mass: `grep -c '#\[test\]'` ueber diese Datei lieferte **0**. Der unabhaengige
// Zweitverifizierer wurde ausschliesslich ueber `crosscheck.py` geprueft — also von aussen, durch
// dieselbe Python-Seite, gegen die er unabhaengig sein soll. Faellt der Kreuzvergleich aus oder
// fehlt ihm ein Vektor (genau das war Fund L4), prueft diesen Verifizierer niemand.
//
// Diese Tests laufen mit `cargo test` und brauchen weder Python noch Netz.
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    fn wert(roh: &str) -> Result<serde_json::Value, String> {
        strict_parse(roh.as_bytes())
    }

    #[test]
    fn the_integer_literal_minus_zero_is_the_integer_zero() {
        // Review of pull request 544 at cb219c81: Python reads -0 as the integer 0. The float literals stay
        // floats, a string stays a string, and -0 as the second element of an array is found as well.
        let v =
            wert(r#"{"a":-0,"b":[1,-0],"c":"-0","d":-0.0,"e":-0e0,"f":{"g":-0}}"#).expect("parsed");
        assert!(v["a"].is_u64() && v["a"].as_u64() == Some(0), "{}", v["a"]);
        assert!(v["b"][1].is_u64(), "{}", v["b"]);
        assert_eq!(v["c"], serde_json::json!("-0"));
        assert!(v["d"].is_f64(), "{}", v["d"]);
        assert!(v["e"].is_f64(), "{}", v["e"]);
        assert!(v["f"]["g"].is_u64(), "{}", v["f"]);
        assert_eq!(
            merkle_ganzzahl(
                &serde_json::json!({"leaf_index": v["a"].clone()}),
                "leaf_index"
            ),
            Ok(Some(0))
        );
    }

    #[test]
    fn anti_paritaet_ein_gewoehnliches_dokument_geht_durch() {
        // ZUERST und nicht verhandelbar: ohne diese Zusicherung bestuende ein Parser, der ALLES
        // abweist, jede Probe darunter.
        let v =
            wert(r#"{"a":1,"b":[1,2,3],"c":{"d":"text"}}"#).expect("sauberes Dokument abgewiesen");
        assert_eq!(v["a"], serde_json::json!(1));
    }

    #[test]
    fn ein_zeitfeld_nennt_einen_echten_kalendermoment() {
        // Codex-Fund P1 an PR 477: die Form allein nahm Monat 13 an, Python wies ihn ab. Dieselben
        // Werte wie REFUSED und ACCEPTED in tests/test_time_fields_read_the_calendar.py.
        for v in [
            "2026-13-15T09:05:00Z",
            "2026-00-10T00:00:00Z",
            "2026-10-32T09:05:00Z",
            "2026-01-00T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-10-15T24:00:00Z",
            "2026-10-15T09:60:00Z",
            "2026-10-15T09:05:61Z",
            "2026-13-15T09:05:00.5Z",
        ] {
            assert!(!is_rfc3339_z(v), "{v} angenommen");
        }
        for v in [
            "2026-10-15T09:05:00Z",
            "2024-02-29T00:00:00Z",
            "2000-02-29T00:00:00Z",
            "2026-12-31T23:59:60Z",
            "2026-10-15T09:05:00.123456Z",
        ] {
            assert!(is_rfc3339_z(v), "{v} abgewiesen");
        }
    }

    #[test]
    fn ein_einsames_surrogat_wird_abgewiesen_ein_paar_nicht() {
        // Lauf 13, Gegenlesung Stelle 6: Python nahm `"\ud800"` an, serde_json weist es ab. Python
        // weist jetzt ebenfalls ab; dieser Test pinnt die Rust-Seite, damit ein Parserwechsel die
        // Paritaet nicht still kippt.
        assert!(
            strict_parse(br#"{"a":"\ud800"}"#).is_err(),
            "einsames Surrogat angenommen"
        );
        assert!(
            strict_parse(br#"{"\udfff":1}"#).is_err(),
            "einsames Surrogat als Schluessel angenommen"
        );
        assert!(
            strict_parse(br#"{"a":"\ud83d\ude00"}"#).is_ok(),
            "gueltiges Paar abgewiesen"
        );
    }

    #[test]
    fn zu_lange_zeichenkette_wird_abgewiesen() {
        let lang = "x".repeat(BUDGET_STRING_LEN + 1);
        let roh = format!("{{\"a\":\"{lang}\"}}");
        let e = wert(&roh).expect_err("eine Zeichenkette ueber der Schranke wurde angenommen");
        assert!(e.contains("string_len"), "falsche Dimension gemeldet: {e}");
        assert!(
            e.contains("budget"),
            "die Meldung nennt das Budget nicht: {e}"
        );
    }

    #[test]
    fn ein_zu_langer_schluessel_wird_ebenso_abgewiesen() {
        // DIE ACHSE, DIE PYTHON ERST SPAETER SCHLOSS (Fund S80, 2026-09-09): der SCHLUESSEL bekam
        // dort weder Schranke noch Abweisung. Eine Nachbildung, die ihn auslaesst, waere von
        // Anfang an die halbe Pruefung.
        let lang = "k".repeat(BUDGET_STRING_LEN + 1);
        let roh = format!("{{\"{lang}\":1}}");
        let e = wert(&roh).expect_err("ein Schluessel ueber der Schranke wurde angenommen");
        assert!(e.contains("string_len"), "falsche Dimension gemeldet: {e}");
    }

    #[test]
    fn zu_tiefe_verschachtelung_wird_abgewiesen() {
        let n = BUDGET_JSON_DEPTH + 5;
        let roh = format!("{}1{}", "[".repeat(n), "]".repeat(n));
        let e = wert(&roh).expect_err("eine zu tiefe Verschachtelung wurde angenommen");
        assert!(
            e.contains("json_depth") || e.contains("recursion"),
            "unerwartete Meldung: {e}"
        );
    }

    #[test]
    fn die_tiefe_knapp_unter_der_schranke_bleibt_erlaubt() {
        // Die Gegenrichtung zur Zeile darueber: der Deckel darf nicht schon darunter beissen,
        // sonst weist er zulaessige Dokumente ab und die Probe oben sagt nichts ueber die Grenze.
        let n = BUDGET_JSON_DEPTH - 2;
        let roh = format!("{}1{}", "[".repeat(n), "]".repeat(n));
        assert!(
            wert(&roh).is_ok(),
            "ein Dokument unter der Tiefenschranke wurde abgewiesen"
        );
    }

    #[test]
    fn zu_viele_knoten_werden_abgewiesen() {
        let n = BUDGET_JSON_NODES + 10;
        let mut roh = String::from("[");
        for i in 0..n {
            if i > 0 {
                roh.push(',');
            }
            roh.push('0');
        }
        roh.push(']');
        let e = wert(&roh).expect_err("ein Dokument ueber der Knotenschranke wurde angenommen");
        assert!(e.contains("json_nodes"), "falsche Dimension gemeldet: {e}");
    }

    #[test]
    fn eine_zu_grosse_eingabe_wird_vor_dem_parsen_abgewiesen() {
        let roh = format!("[{}]", "1,".repeat(BUDGET_INPUT_BYTES / 2 + 10));
        let e =
            strict_parse(roh.as_bytes()).expect_err("eine Eingabe ueber der Schranke ging durch");
        assert!(
            e.contains("input_bytes"),
            "die Eingangsschranke meldete etwas anderes: {e}"
        );
    }

    #[test]
    fn die_meldungsform_ist_die_von_python() {
        // Der Differentialtest der Python-Seite vergleicht Meldungen. Weicht die Form ab, wird aus
        // einer echten Uebereinstimmung ein gemeldeter Unterschied — und aus einem Riegel Laerm.
        assert_eq!(
            budget_ueberschritten("string_len", 1_333_724, 1_000_000),
            "verification budget exceeded: string_len = 1333724 > limit 1000000"
        );
    }

    fn _policy(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("test policy parses")
    }

    #[test]
    fn eine_policy_mit_tippfehler_wird_abgewiesen_statt_still_ignoriert() {
        // Lauf 13 L4 F1 (P0): "relatoins" statt "relations" — Python exit 2, Rust verifizierte mit exit 0.
        let ok = _policy(
            r#"{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","relations":{"reject_superseded":true}}"#,
        );
        assert!(
            policy_huelle_pruefen(&ok).is_ok(),
            "gueltige Policy abgewiesen"
        );
        let typo = _policy(
            r#"{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","relatoins":{"reject_superseded":true}}"#,
        );
        let e = policy_huelle_pruefen(&typo).expect_err("Tippfehler angenommen");
        assert!(
            e.contains("unknown field") && e.contains("relatoins"),
            "{e}"
        );
        let typo_innen = _policy(
            r#"{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","relations":{"reject_supersede":true}}"#,
        );
        let e = policy_huelle_pruefen(&typo_innen).expect_err("Tippfehler in relations angenommen");
        assert!(e.contains("unknown field(s) in relations"), "{e}");
    }

    #[test]
    fn schema_und_policy_id_sind_pflicht_relations_nur_unter_v02() {
        let ohne_schema = _policy(r#"{"policy_id":"p","relations":{}}"#);
        assert!(policy_huelle_pruefen(&ohne_schema)
            .expect_err("ohne schema")
            .contains("unsupported trust policy schema"));
        let v01_rel =
            _policy(r#"{"schema":"proofbundle/trust-policy/v0.1","policy_id":"p","relations":{}}"#);
        assert!(policy_huelle_pruefen(&v01_rel)
            .expect_err("relations unter v0.1")
            .contains("requires schema"));
        let v01_ok = _policy(r#"{"schema":"proofbundle/trust-policy/v0.1","policy_id":"p"}"#);
        assert!(
            policy_huelle_pruefen(&v01_ok).is_ok(),
            "v0.1 ohne relations ist gueltig"
        );
        let ohne_id = _policy(r#"{"schema":"proofbundle/trust-policy/v0.2"}"#);
        assert!(policy_huelle_pruefen(&ohne_id)
            .expect_err("ohne policy_id")
            .contains("policy_id"));
        let kein_objekt = serde_json::json!([1, 2]);
        assert!(
            policy_huelle_pruefen(&kein_objekt).is_err(),
            "Liste als Policy angenommen"
        );
    }

    #[test]
    fn die_schranken_sind_die_von_python() {
        // Die Zahlen stehen hier noch einmal ausgeschrieben, damit eine Aenderung an den
        // Konstanten eine BEWUSSTE ist. Der Abgleich gegen Python fuehrt der Test auf der
        // Gegenseite; dieser hier faengt das versehentliche Verstellen.
        assert_eq!(BUDGET_INPUT_BYTES, 8_388_608);
        assert_eq!(BUDGET_JSON_NODES, 200_000);
        assert_eq!(BUDGET_JSON_DEPTH, 64);
        assert_eq!(BUDGET_STRING_LEN, 1_000_000);
        assert_eq!(BUDGET_SIGNATURES, 512);
        assert_eq!(BUDGET_WITNESSES, 256);
    }

    #[test]
    fn der_budget_bericht_nennt_jede_durchgesetzte_achse() {
        // LAUF12-L1: die MENGE der Achsen ist die Aussage, nicht nur ihre Werte. Lauf 11 schloss
        // vier, Lauf 12 fand die fuenfte und sechste — ein Bericht, der nur die bekannten nennt,
        // haette beide verschwiegen.
        let j = budget_json();
        for name in [
            "input_bytes",
            "json_nodes",
            "json_depth",
            "string_len",
            "signatures",
            "witnesses",
            "merkle_path",
        ] {
            assert!(
                j.contains(&format!("\"{name}\":")),
                "Achse {name} fehlt im Bericht: {j}"
            );
        }
        assert_eq!(
            BUDGET_ACHSEN.len(),
            7,
            "eine Achse kam dazu oder fiel weg — bewusst?"
        );
    }

    // RFC 8032 Abschnitt 7.1, Testvektor 1: ein GUELTIGER Ed25519-Schluessel, damit die Proben
    // unten am Budget scheitern und nicht am Schluessel.
    fn gueltiger_pubkey_b64() -> String {
        let roh = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .expect("hex");
        base64::engine::general_purpose::STANDARD.encode(roh)
    }

    fn umschlag_mit_signaturen(n: usize) -> serde_json::Value {
        let sigs: Vec<serde_json::Value> =
            (0..n).map(|_| serde_json::json!({"sig": "AA=="})).collect();
        serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=", "signatures": sigs})
    }

    #[test]
    fn zu_viele_signaturen_werden_vor_der_pruefung_abgewiesen() {
        // LAUF12-L1 F1 (P0): 601 Signaturen — Python fail-closed, Rust bestaetigte.
        let env = umschlag_mit_signaturen(BUDGET_SIGNATURES + 1);
        let e = verify_dsse(&env, &gueltiger_pubkey_b64(), None)
            .expect_err("ein Umschlag ueber der Signaturschranke wurde geprueft");
        assert!(e.contains("signatures"), "falsche Dimension: {e}");
        assert!(
            e.contains("budget"),
            "die Meldung nennt das Budget nicht: {e}"
        );
    }

    #[test]
    fn genau_die_signaturschranke_bleibt_erlaubt() {
        // Die Gegenrichtung: an der Grenze wird geprueft (und mangels echter Signatur abgelehnt),
        // nicht am Budget verweigert.
        let env = umschlag_mit_signaturen(BUDGET_SIGNATURES);
        let r = verify_dsse(&env, &gueltiger_pubkey_b64(), None);
        assert_eq!(
            r,
            Ok(false),
            "an der Schranke muss geprueft werden, nicht verweigert: {r:?}"
        );
    }

    // A valid Ed25519 public key per index, from a fixed seed, so that n keys are n different keys.
    fn ed25519_pubkey_b64(i: usize) -> String {
        let mut seed = [7u8; 32];
        seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        base64::engine::general_purpose::STANDARD.encode(pk)
    }

    fn trust_pack_mit_root_keyids(n: usize) -> serde_json::Value {
        let kids: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        // Different keys: n keyIds over one key are refused by the alias rule (KR-01) before any
        // budget at the limit could be measured.
        let keys: serde_json::Map<String, serde_json::Value> = kids
            .iter()
            .enumerate()
            .map(|(i, k)| {
                (
                    k.clone(),
                    serde_json::json!({"publicKey": ed25519_pubkey_b64(i)}),
                )
            })
            .collect();
        let statement = serde_json::json!({
            "_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}],
            "predicate": {"keys": keys, "roles": {"root": {"keyIds": kids, "threshold": 1}}}
        });
        let body = serde_json::to_vec(&statement).expect("json");
        serde_json::json!({
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64::engine::general_purpose::STANDARD.encode(body),
            "signatures": [{"keyid": "k0", "sig": "AA=="}]
        })
    }

    #[test]
    fn zu_viele_zeugen_werden_abgewiesen() {
        // LAUF12-L1 F2 (P0): 300 root-keyIds — Python structure_ok=false, Rust Schwelle erfuellt.
        let env = trust_pack_mit_root_keyids(BUDGET_WITNESSES + 1);
        let e = verify_trust_pack_threshold(&env)
            .expect_err("ein Trust Pack ueber der Zeugenschranke wurde geprueft");
        assert!(e.contains("witnesses"), "falsche Dimension: {e}");
    }

    #[test]
    fn genau_die_zeugenschranke_bleibt_erlaubt() {
        let env = trust_pack_mit_root_keyids(BUDGET_WITNESSES);
        let r = verify_trust_pack_threshold(&env).expect("an der Schranke wurde verweigert");
        assert!(!r.0, "eine Junk-Signatur darf die Schwelle nicht erfuellen");
    }

    // Review of 6.6.1: a pack with the Ed25519 keys `r` and `d`, the given root role and `revoked` (absent
    // when None). The signature is junk, so no signature counts; `ersetze` edits the payload as text.
    fn trust_pack_mit_rolle(
        root: serde_json::Value,
        revoked: Option<serde_json::Value>,
        ersetze: Option<(&str, &str)>,
    ) -> serde_json::Value {
        let mut praedikat = serde_json::json!({
            "keys": {"r": {"publicKey": ed25519_pubkey_b64(0)}, "d": {"publicKey": ed25519_pubkey_b64(1)}},
            "roles": {"root": root}
        });
        if let Some(r) = revoked {
            praedikat["revoked"] = r;
        }
        let statement = serde_json::json!({
            "_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}],
            "predicate": praedikat
        });
        let mut body =
            String::from_utf8(serde_json::to_vec(&statement).expect("json")).expect("utf-8");
        if let Some((alt, neu)) = ersetze {
            assert_eq!(body.matches(alt).count(), 1, "{body}");
            body = body.replace(alt, neu);
        }
        serde_json::json!({
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64::engine::general_purpose::STANDARD.encode(body),
            "signatures": [{"keyid": "r", "sig": "AA=="}]
        })
    }

    #[test]
    fn the_role_rules_of_python_hold_for_the_values_the_count_reads() {
        // Review of 6.6.1: at 6.6.0 and at main a threshold of 0 met here with no valid signature (exit
        // 0) and Python refused the pack. Each case is refused with the first error Python reports for it.
        let schwelle = "roles.root: threshold must be an integer >= 1";
        let keyids = "roles.root: keyIds must be a non-empty list of key id strings";
        let revoked_form = "revoked must be a list of keyId strings";
        // role, revoked, an edit of the payload text, the error Python reports first
        type Fall<'a> = (
            serde_json::Value,
            Option<serde_json::Value>,
            Option<(&'a str, &'a str)>,
            &'a str,
        );
        let faelle: Vec<Fall> = vec![
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 0}),
                None,
                None,
                schwelle,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 7}),
                None,
                Some((r#""threshold":7"#, r#""threshold":-0"#)),
                schwelle,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": -1}),
                None,
                None,
                schwelle,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": true}),
                None,
                None,
                schwelle,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1.0}),
                None,
                None,
                schwelle,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": "1"}),
                None,
                None,
                schwelle,
            ),
            (serde_json::json!({"keyIds": ["r"]}), None, None, schwelle),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 2}),
                None,
                None,
                "roles.root: threshold (2) exceeds the number of keyIds (1)",
            ),
            (
                serde_json::json!({"keyIds": ["r", "d"], "threshold": 2}),
                Some(serde_json::json!(["d"])),
                None,
                "roles.root: threshold (2) can never be met \u{2014} only 1 non-revoked keyIds",
            ),
            (
                serde_json::json!({"keyIds": ["r", "x"], "threshold": 1}),
                None,
                None,
                "roles.root: keyId 'x' is not present in keys",
            ),
            (
                serde_json::json!({"keyIds": [], "threshold": 1}),
                None,
                None,
                keyids,
            ),
            (serde_json::json!({"threshold": 1}), None, None, keyids),
            (
                serde_json::json!({"keyIds": ["r", 5], "threshold": 1}),
                None,
                None,
                keyids,
            ),
            (
                serde_json::json!({"keyIds": ["r", ""], "threshold": 1}),
                None,
                None,
                keyids,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1}),
                Some(serde_json::json!(["zz"])),
                None,
                "revoked keyId 'zz' is not present in keys",
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1}),
                Some(serde_json::json!("r")),
                None,
                revoked_form,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1}),
                Some(serde_json::Value::Null),
                None,
                revoked_form,
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1}),
                Some(serde_json::json!([5])),
                None,
                revoked_form,
            ),
            // The root role itself: a field Python does not know is named before keyIds and threshold
            // are read, the first one written first, and a role that is no object is refused as one.
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1, "extra": 1}),
                None,
                None,
                "roles.root: unknown field 'extra'",
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 0, "extra": 1}),
                None,
                None,
                "roles.root: unknown field 'extra'",
            ),
            (
                serde_json::json!({"zz": 1, "keyIds": ["r"], "aa": 2, "threshold": 1}),
                None,
                None,
                "roles.root: unknown field 'zz'",
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 1, "it's": 1}),
                None,
                None,
                "roles.root: unknown field \"it's\"",
            ),
            (
                serde_json::json!(["r"]),
                None,
                None,
                "roles.root: must be an object",
            ),
            (
                serde_json::Value::Null,
                None,
                None,
                "roles.root: must be an object",
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 7}),
                None,
                Some((
                    r#""root":{"keyIds":["r"],"threshold":7}"#,
                    r#""decisionMakers":{"keyIds":["r"],"threshold":1}"#,
                )),
                "roles must be an object that includes a 'root' role",
            ),
            (
                serde_json::json!({"keyIds": ["r"], "threshold": 7}),
                None,
                Some((
                    r#""roles":{"root":{"keyIds":["r"],"threshold":7}}"#,
                    r#""roles":[]"#,
                )),
                "roles must be an object that includes a 'root' role",
            ),
        ];
        for (rolle, revoked, ersetze, text) in faelle {
            let env = trust_pack_mit_rolle(rolle.clone(), revoked.clone(), ersetze);
            let e = verify_trust_pack_threshold(&env).expect_err(&format!(
                "role {rolle} revoked {revoked:?} {ersetze:?} reached the count"
            ));
            assert_eq!(e, text, "role {rolle} revoked {revoked:?} {ersetze:?}");
        }
        // The same pack with rules that hold reaches the count; the junk signature does not meet it, and
        // a keyId named twice counts twice, as in Python.
        let r = verify_trust_pack_threshold(&trust_pack_mit_rolle(
            serde_json::json!({"keyIds": ["r", "d"], "threshold": 1}),
            Some(serde_json::json!(["d"])),
            None,
        ))
        .expect("a pack whose rules hold was refused");
        assert_eq!((r.0, r.1, r.2), (false, 0, 1));
        let r = verify_trust_pack_threshold(&trust_pack_mit_rolle(
            serde_json::json!({"keyIds": ["r", "r"], "threshold": 2}),
            None,
            None,
        ))
        .expect("a keyId named twice was refused");
        assert_eq!((r.0, r.2), (false, 2));
    }

    // KR-01: a pack with the Ed25519 root key `r` and the given further keys, root threshold 1.
    fn trust_pack_mit_schluesseln(
        weitere: serde_json::Value,
        revoked: serde_json::Value,
    ) -> serde_json::Value {
        let mut keys = serde_json::Map::new();
        keys.insert(
            "r".into(),
            serde_json::json!({"publicKey": ed25519_pubkey_b64(0)}),
        );
        for (k, v) in weitere.as_object().expect("object") {
            keys.insert(k.clone(), v.clone());
        }
        let statement = serde_json::json!({
            "_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}],
            "predicate": {"keys": keys, "revoked": revoked,
                          "roles": {"root": {"keyIds": ["r"], "threshold": 1}}}
        });
        let body = serde_json::to_vec(&statement).expect("json");
        serde_json::json!({
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64::engine::general_purpose::STANDARD.encode(body),
            "signatures": [{"keyid": "r", "sig": "AA=="}]
        })
    }

    fn pq_b64(fuellung: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode(vec![fuellung; MLDSA65_SCHLUESSEL_LAENGE])
    }

    fn hybrid(i: usize, pq: &str) -> serde_json::Value {
        serde_json::json!({"alg": "hybrid-ed25519-mldsa65", "publicKey": ed25519_pubkey_b64(i),
                           "publicKeyPq": pq})
    }

    fn alias_meldung(weitere: serde_json::Value, revoked: serde_json::Value) -> String {
        verify_trust_pack_threshold(&trust_pack_mit_schluesseln(weitere, revoked))
            .expect_err("a pack with a key part in two keys was checked")
    }

    #[test]
    fn ein_pq_teil_in_zwei_hybriden_wird_abgewiesen() {
        let pq = pq_b64(0x11);
        let e = alias_meldung(
            serde_json::json!({"h1": hybrid(1, &pq), "h2": hybrid(2, &pq)}),
            serde_json::json!([]),
        );
        assert!(
            e.starts_with("keys['h2'] duplicates the key material of keys['h1']"),
            "{e}"
        );
    }

    #[test]
    fn ein_publickey_in_zwei_ed25519_schluesseln_wird_abgewiesen() {
        let e = alias_meldung(
            serde_json::json!({"d1": {"publicKey": ed25519_pubkey_b64(1)},
                               "d2": {"publicKey": ed25519_pubkey_b64(1)}}),
            serde_json::json!([]),
        );
        assert!(
            e.starts_with("keys['d2'] duplicates the key material of keys['d1']"),
            "{e}"
        );
    }

    #[test]
    fn ein_mldsa_schluessel_als_pq_teil_eines_hybriden_wird_abgewiesen() {
        let pq = pq_b64(0x22);
        let e = alias_meldung(
            serde_json::json!({"m": {"alg": "mldsa65", "publicKey": pq}, "h": hybrid(1, &pq)}),
            serde_json::json!([]),
        );
        assert!(
            e.starts_with("keys['h'] duplicates the key material of keys['m']"),
            "{e}"
        );
    }

    #[test]
    fn auch_ein_widerrufener_schluessel_teilt_keinen_teil() {
        let e = alias_meldung(
            serde_json::json!({"d1": {"publicKey": ed25519_pubkey_b64(1)},
                               "d2": {"publicKey": ed25519_pubkey_b64(1)}}),
            serde_json::json!(["d2"]),
        );
        assert!(e.contains("duplicates the key material"), "{e}");
    }

    #[test]
    fn ein_unlesbarer_schluessel_wird_mit_pythons_erster_meldung_abgewiesen() {
        // Until 7.0.0 this pack was refused here by the alias rule, which read the `publicKey` of the
        // unreadable key `u` as 6.6.0 did. Python's `validate_trust_pack_predicate` names the unknown
        // `alg` of `u` first and the shared key material after it; since C700-L2-03 the form of every
        // key is checked here before the alias rule, so this verifier names the same first reason.
        let e = alias_meldung(
            serde_json::json!({"d1": {"publicKey": ed25519_pubkey_b64(1)},
                               "u": {"alg": "rsa4096", "publicKey": ed25519_pubkey_b64(1)}}),
            serde_json::json!([]),
        );
        assert_eq!(
            e,
            "keys['u'].alg must be one of ('ed25519', 'mldsa65', 'hybrid-ed25519-mldsa65'), \
             got 'rsa4096'"
        );
    }

    // C700-L2-03: a root key the count would read but cannot is a malformed pack, in Python's words,
    // whether or not the signature list names it; the root key `r` alone would meet no threshold
    // either way, because its signature is junk.
    #[test]
    fn die_form_jedes_schluessels_wird_wie_in_python_geprueft() {
        let pq = pq_b64(0x55);
        for (schluessel, erwartet) in [
            (
                serde_json::json!({"publicKey": "!!not-base64!!"}),
                "keys['k'].publicKey is not valid base64".to_string(),
            ),
            (
                serde_json::json!({"publicKey": base64::engine::general_purpose::STANDARD
                    .encode([1u8; 31])}),
                "keys['k'].publicKey must be a 32-byte Ed25519 key (got 31)".to_string(),
            ),
            (
                serde_json::json!(ed25519_pubkey_b64(1)),
                "keys['k'] must be an object with a base64 'publicKey'".to_string(),
            ),
            (
                serde_json::json!({"publicKey": ""}),
                "keys['k'] must be an object with a base64 'publicKey'".to_string(),
            ),
            (
                serde_json::json!({"alg": null, "publicKey": ed25519_pubkey_b64(1)}),
                "keys['k'].alg must be one of ('ed25519', 'mldsa65', 'hybrid-ed25519-mldsa65'), \
                 got None"
                    .to_string(),
            ),
            (
                serde_json::json!({"alg": "mldsa65", "publicKey": ed25519_pubkey_b64(1)}),
                "keys['k'].publicKey must be a 1952-byte ML-DSA-65 key (got 32)".to_string(),
            ),
            (
                serde_json::json!({"alg": "hybrid-ed25519-mldsa65",
                                   "publicKey": ed25519_pubkey_b64(1)}),
                "keys['k'].publicKeyPq is required for alg 'hybrid-ed25519-mldsa65'".to_string(),
            ),
            (
                serde_json::json!({"alg": "hybrid-ed25519-mldsa65",
                                   "publicKey": ed25519_pubkey_b64(1), "publicKeyPq": "%%"}),
                "keys['k'].publicKeyPq is not valid base64".to_string(),
            ),
            (
                serde_json::json!({"alg": "hybrid-ed25519-mldsa65",
                                   "publicKey": ed25519_pubkey_b64(1),
                                   "publicKeyPq": ed25519_pubkey_b64(2)}),
                "keys['k'].publicKeyPq must be a 1952-byte ML-DSA-65 key (got 32)".to_string(),
            ),
        ] {
            let e = verify_trust_pack_threshold(&trust_pack_mit_schluesseln(
                serde_json::json!({ "k": schluessel }),
                serde_json::json!([]),
            ))
            .expect_err("a pack with an unreadable key was checked");
            assert_eq!(e, erwartet);
        }
        // The control: every form above, written right, is a pack whose rules hold.
        let r = verify_trust_pack_threshold(&trust_pack_mit_schluesseln(
            serde_json::json!({"e": {"publicKey": ed25519_pubkey_b64(1)},
                               "m": {"alg": "mldsa65", "publicKey": pq_b64(0x66)},
                               "h": hybrid(2, &pq)}),
            serde_json::json!([]),
        ))
        .expect("a pack whose keys are well formed was refused");
        assert!(!r.0, "a junk signature met the threshold");
    }

    // C700-L3-01: a signature list in which no entry is an object with a string `sig` is malformed,
    // on the DSSE path and on the trust-pack path, in Python's words; one such entry is enough to be
    // judged, and the entries beside it are still skipped.
    #[test]
    fn eine_liste_ohne_signatur_ist_keine_signaturliste() {
        for liste in [
            serde_json::json!([1]),
            serde_json::json!([{}]),
            serde_json::json!([{"sig": 5}]),
            serde_json::json!([{"sig": null}]),
            serde_json::json!([{"keyid": "r"}, "AA=="]),
        ] {
            let env = serde_json::json!({"payloadType": "application/vnd.test",
                                         "payload": "e30=", "signatures": liste.clone()});
            assert_eq!(
                dsse_bestandteile(&env, None).err().as_deref(),
                Some(KEIN_SIGNATUREINTRAG),
                "{liste}"
            );
            let mut pack = trust_pack_mit_schluesseln(serde_json::json!({}), serde_json::json!([]));
            pack["signatures"] = liste.clone();
            assert_eq!(
                verify_trust_pack_threshold(&pack).err().as_deref(),
                Some(KEIN_SIGNATUREINTRAG),
                "{liste}"
            );
        }
        let env = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
                                     "signatures": [1, {"sig": "AA=="}]});
        assert!(dsse_bestandteile(&env, None).is_ok());
        // The pin is read before every rule of the list, as in Python: another payloadType is a
        // verdict (`Ok(None)`) for an empty list and for a list without a signature alike.
        for liste in [
            serde_json::json!([]),
            serde_json::json!([{}]),
            serde_json::json!([1]),
        ] {
            let env = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
                                         "signatures": liste});
            assert!(matches!(
                dsse_bestandteile(&env, Some("application/other+json")),
                Ok(None)
            ));
        }
        let mut pack = trust_pack_mit_schluesseln(serde_json::json!({}), serde_json::json!([]));
        pack["signatures"] = serde_json::json!([1, {"keyid": "r", "sig": "AA=="}]);
        assert_eq!(verify_trust_pack_threshold(&pack).map(|r| r.0), Ok(false));
    }

    #[test]
    fn verschiedene_teile_und_ein_fremdes_publickeypq_bleiben_erlaubt() {
        // Two hybrids with different PQ parts, and an Ed25519 key carrying a `publicKeyPq` equal to
        // one of them: that field is no part of an Ed25519 key (Python `_key_reading`), so nothing is
        // shared. The junk signature then leaves the threshold unmet, exit 1, not malformed.
        let pq = pq_b64(0x33);
        let r = verify_trust_pack_threshold(&trust_pack_mit_schluesseln(
            serde_json::json!({"h1": hybrid(1, &pq), "h2": hybrid(2, &pq_b64(0x44)),
                               "d": {"publicKey": ed25519_pubkey_b64(3), "publicKeyPq": pq}}),
            serde_json::json!([]),
        ))
        .expect("a pack without a shared key part was refused");
        assert!(!r.0, "a junk signature met the threshold");
    }

    #[test]
    fn string_len_zaehlt_zeichen_wie_python() {
        // LAUF12-L1 F3 (P1): 1.000.000 Codepoints eines Zwei-Byte-Zeichens sind 2.000.000 Bytes und
        // genau EIN Zeichen unter der Grenze plus eins. Python zaehlt Zeichen; hier ebenso.
        let an_der_grenze = "\u{e9}".repeat(BUDGET_STRING_LEN);
        assert!(
            wert(&format!("{{\"a\":\"{an_der_grenze}\"}}")).is_ok(),
            "ein Feld mit genau string_len Zeichen (aber mehr Bytes) wurde abgewiesen"
        );
        let drueber = "\u{e9}".repeat(BUDGET_STRING_LEN + 1);
        let e =
            wert(&format!("{{\"a\":\"{drueber}\"}}")).expect_err("ein Zeichen zu viel ging durch");
        assert!(
            e.contains(&format!("string_len = {}", BUDGET_STRING_LEN + 1)),
            "die Meldung zaehlt nicht in Zeichen: {e}"
        );
    }

    #[test]
    fn read_file_liest_keine_nicht_regulaere_datei() {
        // LAUF12-L1 F5 (P1): eine FIFO traegt die stat-Groesse 0 und passierte die Metadaten-
        // Vorpruefung. Ein Verzeichnis ist die naechste Nicht-Regulaerdatei, die ein Test ohne
        // Sonderrechte anlegen kann; die Eigenschaft (`is_file`) ist dieselbe.
        let d = std::env::temp_dir();
        let e = read_file_begrenzt(&d).expect_err("ein Verzeichnis wurde gelesen");
        assert!(e.contains("not a regular file"), "unerwartete Meldung: {e}");
    }

    #[test]
    fn read_file_kappt_das_lesen_selbst() {
        let d = std::env::temp_dir().join(format!("pb_verify_rs_lesekappe_{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("tmp");
        let gross = d.join("gross.json");
        std::fs::write(&gross, vec![b'1'; BUDGET_INPUT_BYTES + 1]).expect("write");
        let e = read_file_begrenzt(&gross).expect_err("ueber der Schranke gelesen");
        assert!(e.contains("input_bytes"), "unerwartete Meldung: {e}");
        // read_input tells the budget apart by the text budget_ueberschritten writes, and a file
        // that cannot be read stays unreadable.
        assert!(budget_ueberschritten("input_bytes", 2, 1).starts_with(INPUT_BUDGET_REFUSAL));
        assert!(matches!(read_input(&gross), Err(ReadRefusal::OverBudget)));
        assert!(matches!(read_input(&d.join("fehlt.json")),
            Err(ReadRefusal::Unreadable(m)) if m.starts_with("cannot read ")));
        let klein = d.join("klein.json");
        std::fs::write(&klein, b"{\"a\":1}").expect("write");
        assert_eq!(read_file_begrenzt(&klein).expect("klein"), b"{\"a\":1}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_header_fields_are_read_before_the_signature() {
        // Z381 F2: `schema`, `signature.alg` and `merkle.hash_alg` take exactly the values Python
        // accepts, and a wrong one is malformed (exit 2) even when the signature would fail too.
        let roh = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/example_bundle.json"
        ))
        .expect("examples/example_bundle.json");
        let gut = strict_parse(&roh).expect("the example parses");
        assert_eq!(
            verify_bundle(&gut, None, None),
            Ok(true),
            "the example verifies"
        );
        let mit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = gut.clone();
            f(&mut v);
            v
        };
        let falle: [(&str, serde_json::Value); 6] = [
            (
                "schema absent",
                mit(&|v| {
                    v.as_object_mut().unwrap().remove("schema");
                }),
            ),
            (
                "schema v9",
                mit(&|v| v["schema"] = serde_json::json!("proofbundle/v9")),
            ),
            (
                "alg absent",
                mit(&|v| {
                    v["signature"].as_object_mut().unwrap().remove("alg");
                }),
            ),
            (
                "alg rsa",
                mit(&|v| v["signature"]["alg"] = serde_json::json!("rsa-pss-sha256")),
            ),
            (
                "hash_alg absent",
                mit(&|v| {
                    v["merkle"].as_object_mut().unwrap().remove("hash_alg");
                }),
            ),
            (
                "hash_alg sha1",
                mit(&|v| v["merkle"]["hash_alg"] = serde_json::json!("sha1")),
            ),
        ];
        for (name, v) in &falle {
            assert!(verify_bundle(v, None, None).is_err(), "{name}: not refused");
            // the same header with a signature that does not verify: still malformed, not FAIL
            let mut kaputt = v.clone();
            kaputt["signature"]["sig_b64"] =
                serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0u8; 64]));
            assert!(
                verify_bundle(&kaputt, None, None).is_err(),
                "{name}: a failing signature was decided before the header"
            );
        }
    }

    #[test]
    fn the_structure_is_read_to_the_end_before_the_verdict() {
        // Review of 6.6.1, round r2b, measured with kreis_probe_paritaet_3.sh: Python records a check that
        // does not hold and reads on, so a structural defect after it is malformed (exit 2). This function
        // returned Ok(false) at the first such check and never saw a later defect.
        let roh = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/example_bundle.json"
        ))
        .expect("examples/example_bundle.json");
        let gut = strict_parse(&roh).expect("the example parses");
        assert_eq!(
            verify_bundle(&gut, None, None),
            Ok(true),
            "the example verifies"
        );
        let std = base64::engine::general_purpose::STANDARD;
        let fremde_wurzel = std.encode([0u8; 32]);
        let mit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = gut.clone();
            f(&mut v);
            v
        };
        let falsche_signatur = |v: &mut serde_json::Value| {
            v["signature"]["sig_b64"] = serde_json::json!(std.encode([0u8; 64]));
        };
        let falscher_einschluss = |v: &mut serde_json::Value| {
            let n = v["merkle"]["tree_size"].as_u64().expect("tree_size");
            v["merkle"]["tree_size"] = serde_json::json!(n + 1);
        };
        let ohne_leaf_index = |v: &mut serde_json::Value| {
            v["merkle"]
                .as_object_mut()
                .expect("merkle")
                .remove("leaf_index");
        };
        let sd_kein_objekt = |v: &mut serde_json::Value| {
            v["sd_jwt_vc"] = serde_json::json!(5);
        };
        // THE COUNTER-DIRECTION: each failed check alone is a verdict, not malformed input.
        assert_eq!(
            verify_bundle(&mit(&falsche_signatur), None, None),
            Ok(false)
        );
        assert_eq!(
            verify_bundle(&mit(&falscher_einschluss), None, None),
            Ok(false)
        );
        assert_eq!(
            verify_bundle(&gut, Some(fremde_wurzel.as_str()), None),
            Ok(false)
        );
        assert_eq!(
            verify_bundle(&gut, None, Some(ExpectedTreeSize::Never)),
            Ok(false)
        );
        // Each failed check followed by a structural defect: malformed, as in Python.
        let nach_der_signatur = mit(&|v| {
            falsche_signatur(v);
            ohne_leaf_index(v);
        });
        assert!(
            verify_bundle(&nach_der_signatur, None, None).is_err(),
            "a missing leaf_index after a failed signature was not seen"
        );
        let sd_nach_der_signatur = mit(&|v| {
            falsche_signatur(v);
            sd_kein_objekt(v);
        });
        assert!(
            verify_bundle(&sd_nach_der_signatur, None, None).is_err(),
            "an sd_jwt_vc that is no object after a failed signature was not seen"
        );
        let sd_nach_dem_einschluss = mit(&|v| {
            falscher_einschluss(v);
            sd_kein_objekt(v);
        });
        assert!(
            verify_bundle(&sd_nach_dem_einschluss, None, None).is_err(),
            "an sd_jwt_vc that is no object after a failed inclusion proof was not seen"
        );
        let sd = mit(&sd_kein_objekt);
        assert!(
            verify_bundle(&sd, Some(fremde_wurzel.as_str()), None).is_err(),
            "an sd_jwt_vc that is no object after a root that does not match was not seen"
        );
        assert!(
            verify_bundle(&sd, None, Some(ExpectedTreeSize::Never)).is_err(),
            "an sd_jwt_vc that is no object after a tree size that does not match was not seen"
        );
        // THE OTHER ARM OF THE INCLUSION CHECK (cloud circle at 40a4d5f9, 2026-11-20): since round r3b the
        // inclusion check fails in two arms, a proof that does not reach the root and one that is never computed
        // (a negative index or size, a path over the budget). The cases above reach only the first, so an early
        // return put back in the second passed this test. Each value alone is a verdict, and with a structural
        // defect after it malformed, as in Python.
        let negativ = |feld: &'static str| {
            move |v: &mut serde_json::Value| {
                v["merkle"][feld] = serde_json::json!(-1);
            }
        };
        let schritt = std.encode([0u8; 32]);
        let nie_berechnet: Vec<Abwandlung> = vec![
            ("a negative leaf_index", Box::new(negativ("leaf_index"))),
            ("a negative tree_size", Box::new(negativ("tree_size"))),
            (
                "a path over the budget",
                Box::new(move |v: &mut serde_json::Value| {
                    v["merkle"]["inclusion_proof_b64"] =
                        serde_json::json!(vec![schritt.clone(); BUDGET_MERKLE_PATH + 1]);
                }),
            ),
        ];
        for (name, f) in &nie_berechnet {
            assert_eq!(
                verify_bundle(&mit(f.as_ref()), None, None),
                Ok(false),
                "{name} alone"
            );
            let danach = mit(&|v| {
                f(v);
                sd_kein_objekt(v);
            });
            assert!(
                verify_bundle(&danach, None, None).is_err(),
                "an sd_jwt_vc that is no object after {name} was not seen"
            );
        }
    }

    /// A named change of a bundle, for the case lists below.
    type Abwandlung = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);

    /// The example bundle with `f` applied and, when `falsch`, a signature that does not verify.
    fn abgewandelt(falsch: bool, f: impl Fn(&mut serde_json::Value)) -> serde_json::Value {
        let roh = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/example_bundle.json"
        ))
        .expect("examples/example_bundle.json");
        let mut v = strict_parse(&roh).expect("the example parses");
        f(&mut v);
        if falsch {
            v["signature"]["sig_b64"] =
                serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0u8; 64]));
        }
        v
    }

    #[test]
    fn what_python_records_as_a_failed_check_is_no_format_error_here() {
        // Review of 6.6.1, round r3b: since `verify_bundle` reads on after a failed signature, each value it
        // refused as malformed where Python records a failed check decided the exit of such a bundle too,
        // 2 here and 1 in Python (1 and 1 on 6.6.0, which stopped at the signature).
        let std = base64::engine::general_purpose::STANDARD;
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let schritt = std.encode([0u8; 32]);
        let schritte = move |n: usize, letzter: serde_json::Value| {
            let mut s = vec![serde_json::json!(schritt.clone()); n - 1];
            s.push(letzter);
            serde_json::Value::Array(s)
        };
        let gut = abgewandelt(false, |_| {});
        assert_eq!(
            verify_bundle(&gut, None, None),
            Ok(true),
            "the example verifies"
        );
        let schluessel = gut["signature"]["public_key_b64"].clone();
        let kein_punkt = (2u16..1000)
            .map(|y| {
                let mut b = [0u8; 32];
                b[..2].copy_from_slice(&y.to_le_bytes());
                b
            })
            .find(|b| VerifyingKey::from_bytes(b).is_err())
            .expect("a y that is no point of the curve");
        let jwt = |sig: &str| {
            format!(
                "{}.{}.{sig}",
                url.encode(br#"{"alg":"EdDSA"}"#),
                url.encode(b"{}")
            )
        };
        let null64 = url.encode([0u8; 64]);
        let sd = |compact: String, key: serde_json::Value| {
            move |v: &mut serde_json::Value| {
                v["sd_jwt_vc"] = serde_json::json!({"compact": compact.clone(), "issuer_public_key_b64": key.clone()});
            }
        };
        let fehlschlag: Vec<Abwandlung> = vec![
            (
                "a negative leaf_index",
                Box::new(|v: &mut serde_json::Value| {
                    v["merkle"]["leaf_index"] = serde_json::json!(-1)
                }),
            ),
            (
                "a negative tree_size",
                Box::new(|v: &mut serde_json::Value| {
                    v["merkle"]["tree_size"] = serde_json::json!(-1)
                }),
            ),
            (
                "a proof over the path budget with a step that is not base64",
                {
                    let s = schritte(BUDGET_MERKLE_PATH + 1, serde_json::json!("@@@@"));
                    Box::new(move |v: &mut serde_json::Value| {
                        v["merkle"]["inclusion_proof_b64"] = s.clone()
                    })
                },
            ),
            (
                "a proof over the path budget with a step that is no string",
                {
                    let s = schritte(BUDGET_MERKLE_PATH + 1, serde_json::json!(5));
                    Box::new(move |v: &mut serde_json::Value| {
                        v["merkle"]["inclusion_proof_b64"] = s.clone()
                    })
                },
            ),
            (
                "an issuer JWT whose segments are not base64url",
                Box::new(sd("@@@.@@@.@@@".into(), schluessel.clone())),
            ),
            (
                "an issuer key of 31 bytes",
                Box::new(sd(jwt(&null64), serde_json::json!(std.encode([7u8; 31])))),
            ),
            (
                "an issuer key that is no point",
                Box::new(sd(jwt(&null64), serde_json::json!(std.encode(kein_punkt)))),
            ),
            (
                "an issuer signature that is not base64url",
                Box::new(sd(jwt("@@@"), schluessel.clone())),
            ),
            (
                "an empty issuer key",
                Box::new(sd(jwt(&null64), serde_json::json!(""))),
            ),
            // A key that is no string and that Python reads as false is no key; were it read as one, it would be
            // malformed. The empty string above does not tell the two readings apart, these two do.
            (
                "an issuer key of null",
                Box::new(sd(jwt(&null64), serde_json::Value::Null)),
            ),
            (
                "an issuer key of false",
                Box::new(sd(jwt(&null64), serde_json::json!(false))),
            ),
        ];
        for (name, f) in &fehlschlag {
            for falsch in [false, true] {
                assert_eq!(
                    verify_bundle(&abgewandelt(falsch, f), None, None),
                    Ok(false),
                    "{name}, wrong signature: {falsch}"
                );
            }
        }
        // `"sd_jwt_vc": null` is no block, as `bundle.get` reads it.
        let ohne = |v: &mut serde_json::Value| v["sd_jwt_vc"] = serde_json::Value::Null;
        assert_eq!(
            verify_bundle(&abgewandelt(false, ohne), None, None),
            Ok(true)
        );
        assert_eq!(
            verify_bundle(&abgewandelt(true, ohne), None, None),
            Ok(false)
        );
        // THE COUNTER-DIRECTION: what Python raises on stays malformed. At the budget every step is decoded,
        // and an issuer key Python reads as true is decoded before the compact form is looked at.
        let formfehler: Vec<Abwandlung> = vec![
            (
                "a proof at the path budget with a step that is not base64",
                {
                    let s = schritte(BUDGET_MERKLE_PATH, serde_json::json!("@@@@"));
                    Box::new(move |v: &mut serde_json::Value| {
                        v["merkle"]["inclusion_proof_b64"] = s.clone()
                    })
                },
            ),
            (
                "a leaf_index that is no integer",
                Box::new(|v: &mut serde_json::Value| {
                    v["merkle"]["leaf_index"] = serde_json::json!(1.5)
                }),
            ),
            (
                "an issuer key that is not base64, beside a compact form of one part",
                Box::new(sd("x".into(), serde_json::json!("@@@@"))),
            ),
            (
                "an issuer key that is no string",
                Box::new(sd("x".into(), serde_json::json!(5))),
            ),
        ];
        for (name, f) in &formfehler {
            for falsch in [false, true] {
                assert!(
                    verify_bundle(&abgewandelt(falsch, f), None, None).is_err(),
                    "{name}, wrong signature: {falsch}, was not malformed"
                );
            }
        }
    }

    #[test]
    fn the_fields_of_a_bundle_are_a_closed_set_as_in_python() {
        // Deep gate D for 7.0.0, C700R3-L6-05: each form Python's `_verify_bundle` refuses with BundleFormatError
        // is malformed here too, with the signature as it is and with one that does not verify.
        let feld = |wo: &'static str| {
            move |v: &mut serde_json::Value| {
                if wo == "bundle" {
                    v["x"] = serde_json::json!(1);
                } else {
                    v[wo]["x"] = serde_json::json!(1);
                }
            }
        };
        let anker =
            |wert: serde_json::Value| move |v: &mut serde_json::Value| v["anchors"] = wert.clone();
        let sd_mit_fremdem_feld = |v: &mut serde_json::Value| {
            v["sd_jwt_vc"] =
                serde_json::json!({"compact": "x", "issuer_public_key_b64": "", "x": 1});
        };
        let formfehler: Vec<Abwandlung> = vec![
            ("an unknown top-level field", Box::new(feld("bundle"))),
            ("an unknown field in signature", Box::new(feld("signature"))),
            ("an unknown field in merkle", Box::new(feld("merkle"))),
            (
                "an unknown field in sd_jwt_vc",
                Box::new(sd_mit_fremdem_feld),
            ),
            (
                "anchors that is no list",
                Box::new(anker(serde_json::json!(5))),
            ),
            (
                "anchors that is an object",
                Box::new(anker(serde_json::json!({}))),
            ),
            (
                "an anchor that is no object",
                Box::new(anker(serde_json::json!([5]))),
            ),
            (
                "an anchor with the target statement",
                Box::new(anker(serde_json::json!([{"target": "statement"}]))),
            ),
            (
                "an anchor without a target",
                Box::new(anker(serde_json::json!([{}]))),
            ),
            (
                "an anchor whose target is null",
                Box::new(anker(serde_json::json!([{"target": null}]))),
            ),
            (
                "an anchor whose target is a list",
                Box::new(anker(serde_json::json!([{"target": ["receipt"]}]))),
            ),
            (
                "a second anchor with another target",
                Box::new(anker(
                    serde_json::json!([{"target": "receipt"}, {"target": "x"}]),
                )),
            ),
        ];
        for (name, f) in &formfehler {
            for falsch in [false, true] {
                assert!(
                    verify_bundle(&abgewandelt(falsch, f), None, None).is_err(),
                    "{name}, wrong signature: {falsch}, was not malformed"
                );
            }
        }
        // THE COUNTER-DIRECTION: what Python accepts keeps its verdict.
        let erlaubt: Vec<Abwandlung> = vec![
            ("anchors null", Box::new(anker(serde_json::Value::Null))),
            ("no anchors", Box::new(anker(serde_json::json!([])))),
            (
                "an anchor on the receipt",
                Box::new(anker(
                    serde_json::json!([{"target": "receipt", "type": "t"}]),
                )),
            ),
            (
                "an anchor on the preregistration",
                Box::new(anker(serde_json::json!([{"target": "preRegistration"}]))),
            ),
            (
                "sd_jwt_vc null",
                Box::new(|v: &mut serde_json::Value| v["sd_jwt_vc"] = serde_json::Value::Null),
            ),
        ];
        for (name, f) in &erlaubt {
            assert_eq!(
                verify_bundle(&abgewandelt(false, f), None, None),
                Ok(true),
                "{name}"
            );
            assert_eq!(
                verify_bundle(&abgewandelt(true, f), None, None),
                Ok(false),
                "{name}, wrong signature"
            );
        }
        // Python's words for the field names (`render_keys_safe`).
        assert_eq!(
            verify_bundle(&abgewandelt(false, feld("bundle")), None, None),
            Err("unknown field(s) in bundle: [\"'x'\"]".to_string())
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_file_reads_a_file_under_a_name_that_is_not_utf8() {
        // Z381 (F1): a Unix file name is a byte string. Python reads `ok\xff.json`; until Z381 this
        // verifier panicked in the standard library's `args()` (exit 101) before any read, and
        // `read_file_begrenzt` took only `&str`. The path now stays raw up to the read.
        use std::os::unix::ffi::OsStrExt;
        let d = std::env::temp_dir().join(format!("pb_verify_rs_z381_{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("tmp");
        let raw = d.join(OsStr::from_bytes(b"ok\xff.json"));
        std::fs::write(&raw, b"{\"a\":1}").expect("write");
        assert_eq!(
            read_file_begrenzt(&raw).expect("a name that is not UTF-8"),
            b"{\"a\":1}"
        );
        let missing = d.join(OsStr::from_bytes(b"missing\xff.json"));
        let e = read_file_begrenzt(&missing).expect_err("a missing file was read");
        assert!(
            e.starts_with("cannot read ") && e.contains("missing\u{FFFD}.json"),
            "unexpected message: {e}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn ziel(state: &'static str, digest: Option<&str>) -> TargetInfo {
        TargetInfo {
            verified: true,
            verified_under: String::new(),
            subject_digest: digest.map(String::from),
            subject_state: state,
            relationships: None,
            payload_malformed: false,
        }
    }

    #[test]
    fn ein_subjekt_pin_nennt_seinen_grund_mit_dem_code_von_python() {
        // S32: jeder Zustand seinen eigenen Code, in der Reihenfolge von Python. Bis 2026-09-25
        // war das Urteil richtig und der Grund weg — drei Zustaende waren ein `None`.
        let d = "a".repeat(64);
        let kante = serde_json::json!({"relation": "supersedes",
            "targetReceiptDigest": {"digestAlgorithm": "jcs-sha256-v1", "digest": "b".repeat(64)},
            "targetSubjectDigest": {"digestAlgorithm": "jcs-sha256-v1", "digest": d.clone()}});
        let faelle = [
            (
                ziel("ambiguous", None),
                Some("RELATION_TARGET_SUBJECT_AMBIGUOUS"),
            ),
            (
                ziel("absent", None),
                Some("RELATION_TARGET_SUBJECT_MISSING"),
            ),
            (
                ziel("malformed", None),
                Some("RELATION_TARGET_SUBJECT_MALFORMED"),
            ),
            (
                ziel("present", Some(&"c".repeat(64))),
                Some("RELATION_TARGET_SUBJECT_MISMATCH"),
            ),
            (ziel("present", Some(&d)), None),
        ];
        for (t, code) in faelle {
            let got = target_subject_pin_error(&kante, &t);
            match code {
                None => assert!(got.is_none(), "ein gleiches Subjekt meldete {got:?}"),
                Some(c) => assert!(
                    got.as_deref().unwrap_or("").contains(c),
                    "{}: erwartet {c}, bekommen {got:?}",
                    t.subject_state
                ),
            }
        }
        // Ohne deklarierten Pin gibt es nichts zu pruefen, in keinem Zustand.
        let ohne = serde_json::json!({"relation": "supersedes",
            "targetReceiptDigest": {"digestAlgorithm": "jcs-sha256-v1", "digest": "b".repeat(64)}});
        assert!(target_subject_pin_error(&ohne, &ziel("absent", None)).is_none());
    }

    #[test]
    fn an_empty_container_is_malformed_not_unverified() {
        // S106 (6.2.0 E1): Python `dsse.verify_envelope` raises "must be a non-empty list/string",
        // and here the empty list ran through the loop to Ok(false). Two taxonomies for the same
        // bytes; now one.
        let leer = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
                                      "signatures": []});
        let e = verify_dsse(&leer, &gueltiger_pubkey_b64(), None)
            .expect_err("an empty signature list was reported as 'not verified'");
        assert_eq!(e, LEERE_SIGNATURLISTE);
        let ohne_typ = serde_json::json!({"payloadType": "", "payload": "e30=",
                                          "signatures": [{"sig": "AA=="}]});
        let e = verify_dsse(&ohne_typ, &gueltiger_pubkey_b64(), None)
            .expect_err("an empty payloadType was accepted");
        assert_eq!(e, LEERER_PAYLOADTYPE);
        // THE COUNTER-DIRECTION: a present signature that does not match stays a verdict, not an error.
        let muell = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
                                       "signatures": [{"sig": "AA=="}]});
        assert_eq!(
            verify_dsse(&muell, &gueltiger_pubkey_b64(), None),
            Ok(false)
        );
    }

    #[test]
    fn the_trust_pack_checks_the_list_before_the_statement() {
        // Python's order: payload, signature list, cap, THEN the statement. A payload without a
        // predicate must not hide the reason when the list is empty.
        let leer = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
                                      "payload": "e30=", "signatures": []});
        let e = verify_trust_pack_threshold(&leer)
            .expect_err("an empty signature list produced a threshold verdict");
        assert_eq!(e, LEERE_SIGNATURLISTE);
        // With a list present, the statement is judged next: its `_type` first, then its subject (since
        // 2026-10-17), then its predicate.
        let voll = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
                                      "payload": "e30=", "signatures": [{"keyid": "k", "sig": "AA=="}]});
        let e = verify_trust_pack_threshold(&voll).expect_err("a payload without _type passed");
        assert!(e.contains("_type is absent"), "{e}");
        let std = base64::engine::general_purpose::STANDARD;
        let ohne_subjekt = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
            "payload": std.encode(serde_json::to_vec(&serde_json::json!({"_type": INTOTO_STATEMENT_TYPE}))
                .expect("json")),
            "signatures": [{"keyid": "k", "sig": "AA=="}]});
        let e = verify_trust_pack_threshold(&ohne_subjekt)
            .expect_err("a statement without a subject passed");
        assert!(e.contains("subject is required"), "{e}");
        let ohne_praedikat = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
            "payload": std.encode(serde_json::to_vec(&serde_json::json!({"_type": INTOTO_STATEMENT_TYPE,
                "subject": [{"digest": {"sha256": "0".repeat(64)}}]}))
                .expect("json")),
            "signatures": [{"keyid": "k", "sig": "AA=="}]});
        let e = verify_trust_pack_threshold(&ohne_praedikat)
            .expect_err("a statement without a predicate passed");
        assert!(e.contains("predicate"), "{e}");
    }

    #[test]
    fn a_string_is_shown_as_python_repr_shows_it() {
        // Each expected text is what CPython's repr() prints for the same string.
        for (roh, erwartet) in [
            ("abc", "'abc'"),
            ("a'b", "\"a'b\""),
            ("a'b\"c", "'a\\'b\"c'"),
            ("a\"b", "'a\"b'"),
            ("a\\b", "'a\\\\b'"),
            ("a\tb\nc\rd", "'a\\tb\\nc\\rd'"),
            ("\u{1}\u{7f}", "'\\x01\\x7f'"),
            ("pr\u{fc}fung", "'pr\u{fc}fung'"),
        ] {
            assert_eq!(py_str_repr(roh), erwartet, "{roh:?}");
        }
        // Each is what CPython's repr() prints; the first three came out raw or as JSON before
        // 2026-10-18.
        for (roh, erwartet) in [
            ("a\u{85}b", "'a\\x85b'"),
            ("a\u{a0}b", "'a\\xa0b'"),
            ("a\u{2028}b", "'a\\u2028b'"),
        ] {
            assert_eq!(py_str_repr(roh), erwartet, "{roh:?}");
        }
        assert_eq!(wie_python_zeigt(&serde_json::json!(5)), "5");
        assert_eq!(wie_python_zeigt(&serde_json::Value::Null), "None");
        assert_eq!(
            wie_python_zeigt(&serde_json::json!(["x", true])),
            "['x', True]"
        );
    }

    #[test]
    fn ein_langer_text_wird_wie_render_safe_gekuerzt() {
        // review round 3 of fix class B: `_type` and `alg` are shown as Python's render_safe shows them
        let lang = "x".repeat(300);
        let gezeigt = wie_render_safe_zeigt(&serde_json::json!(lang));
        assert_eq!(gezeigt, py_render_str(&lang));
        assert!(gezeigt.contains("..."), "{gezeigt}");
        assert_eq!(gezeigt.chars().count(), 256, "{gezeigt}");
        assert_eq!(
            wie_render_safe_zeigt(&serde_json::json!("ed448")),
            "'ed448'"
        );
        for v in [
            serde_json::json!(5),
            serde_json::Value::Null,
            serde_json::json!(["x", true]),
        ] {
            assert_eq!(wie_render_safe_zeigt(&v), wie_python_zeigt(&v));
        }
        // review round 4: widths, depth, sorted keys and the 512 cap, each value with the text Python's render_safe
        // printed for it on 2026-12-01 (Python 3.10.12, the venv of the measurement)
        for (wert, python) in [
            (
                serde_json::json!([0, 1, 2, 3, 4, 5, 6, 7, 8]),
                "[0, 1, 2, 3, 4, 5, 6, 7, ...]",
            ),
            (
                serde_json::json!({"k0": 0, "k1": 1, "k2": 2, "k3": 3, "k4": 4, "k5": 5, "k6": 6, "k7": 7, "k8": 8}),
                "{'k0': 0, 'k1': 1, 'k2': 2, 'k3': 3, 'k4': 4, 'k5': 5, 'k6': 6, 'k7': 7, ...}",
            ),
            (serde_json::json!([[[[[1]]]]]), "[[[[[...]]]]]"),
            (
                serde_json::json!({"a": {"b": {"c": {"d": {"e": 1}}}}}),
                "{'a': {'b': {'c': {'d': {...}}}}}",
            ),
            (serde_json::json!([]), "[]"),
            (serde_json::json!({}), "{}"),
            (serde_json::json!([[]]), "[[]]"),
            (serde_json::json!([{}]), "[{}]"),
            (
                serde_json::json!({"b": 1, "a": [true, null]}),
                "{'a': [True, None], 'b': 1}",
            ),
        ] {
            assert_eq!(wie_render_safe_zeigt(&wert), python, "{wert}");
        }
        let breit = wie_render_safe_zeigt(&serde_json::Value::Array(vec![
            serde_json::json!(
                "x".repeat(200)
            );
            4
        ]));
        assert_eq!(breit.chars().count(), 512, "{breit}");
        assert!(breit.ends_with("xxx..."), "{breit}");
    }

    #[test]
    fn a_pack_under_another_payload_type_is_refused_in_pythons_order() {
        // Measured with the Codex finding on PR 282: signed under `application/vnd.other+json`, the pack
        // met its threshold here and Python refused it as a payloadType confusion.
        let mut env = trust_pack_mit_root_keyids(1);
        env["payloadType"] = serde_json::json!("application/vnd.other+json");
        assert_eq!(
            verify_trust_pack_threshold(&env).expect_err("a pack under another type was judged"),
            "envelope.payloadType is 'application/vnd.other+json', expected \
             'application/vnd.in-toto+json' (payloadType-confusion, fail-closed)"
        );
        // Python's order: the list and its cap before the pin, the pin before the Statement.
        let mut leer = env.clone();
        leer["signatures"] = serde_json::json!([]);
        assert_eq!(
            verify_trust_pack_threshold(&leer).expect_err("an empty list was judged"),
            LEERE_SIGNATURLISTE
        );
        env["payload"] = serde_json::json!("e30=");
        let e =
            verify_trust_pack_threshold(&env).expect_err("a pack under another type was judged");
        assert!(e.contains("payloadType-confusion"), "{e}");
        let mut ohne = trust_pack_mit_root_keyids(1);
        ohne.as_object_mut().expect("object").remove("payloadType");
        let e = verify_trust_pack_threshold(&ohne).expect_err("a pack without a type was judged");
        assert!(e.starts_with("envelope.payloadType is None"), "{e}");
    }

    #[test]
    fn a_pack_that_is_no_in_toto_statement_v1_meets_no_threshold() {
        // Codex on PR 282: Python's `verify_trust_pack` refuses such a pack (structure_ok=false), and
        // this slice counted its signatures. The control proves each refusal comes from `_type`.
        let mut env = trust_pack_mit_root_keyids(1);
        let std = base64::engine::general_purpose::STANDARD;
        let statement: serde_json::Value = serde_json::from_slice(
            &std.decode(env["payload"].as_str().expect("payload"))
                .expect("b64"),
        )
        .expect("json");
        assert!(
            verify_trust_pack_threshold(&env).is_ok(),
            "control: the pack with the right _type is refused"
        );
        for (name, wert) in [
            ("absent", None),
            ("null", Some(serde_json::Value::Null)),
            (
                "v0.1",
                Some(serde_json::json!("https://in-toto.io/Statement/v0.1")),
            ),
            ("a list", Some(serde_json::json!([INTOTO_STATEMENT_TYPE]))),
        ] {
            let mut s = statement.clone();
            match wert {
                None => {
                    s.as_object_mut().expect("object").remove("_type");
                }
                Some(v) => s["_type"] = v,
            }
            env["payload"] = serde_json::json!(std.encode(serde_json::to_vec(&s).expect("json")));
            let e = verify_trust_pack_threshold(&env)
                .expect_err("a pack that is no in-toto Statement v1 was judged");
            assert!(
                e.contains("not an in-toto Statement v1: _type is"),
                "{name}: {e}"
            );
        }
    }

    #[test]
    fn a_statement_without_a_usable_subject_is_no_statement() {
        // 2026-10-17, the neighbour of L5-03: the subject belongs to the one Statement gate, with the words of
        // Python `_statement_payload.statement_subject_problem` (each expected text is Python's refusal).
        let basis = serde_json::json!({"_type": INTOTO_STATEMENT_TYPE, "predicateType": "x", "predicate": {}});
        let mit = |subjekt: Option<serde_json::Value>| {
            let mut s = basis.clone();
            if let Some(v) = subjekt {
                s["subject"] = v;
            }
            statement_typ_problem(&s)
        };
        let vorne = "DSSE payload is not an in-toto Statement v1: ";
        for (subjekt, erwartet) in [
            (
                None,
                "subject is required: a non-empty array of ResourceDescriptors, each with a digest",
            ),
            (
                Some(serde_json::Value::Null),
                "subject must be an array of ResourceDescriptors, got NoneType",
            ),
            (
                Some(serde_json::json!([])),
                "subject must name at least one artifact, got an empty array",
            ),
            (
                Some(serde_json::json!(["a"])),
                "subject[0] must be a ResourceDescriptor object, got str",
            ),
            (
                Some(serde_json::json!([{"name": "a"}])),
                "subject[0] MUST carry digest (subject artifacts are matched by digest alone)",
            ),
            (
                Some(serde_json::json!([{"digest": 1.5}])),
                "subject[0]: digest must be a DigestSet object, got float",
            ),
            (
                Some(serde_json::json!([{"digest": {}}])),
                "subject[0]: digest is empty",
            ),
            (
                Some(serde_json::json!([{"digest": {"": "a"}}])),
                "subject[0]: digest has an empty algorithm name",
            ),
            (
                Some(serde_json::json!([{"digest": {"x'y": 5}}])),
                "subject[0]: digest \"x'y\" must be a non-empty string",
            ),
            (
                Some(serde_json::json!([{"digest": {"sha256": "A".repeat(64)}}])),
                "subject[0]: digest 'sha256' must be 64 lowercase hex characters",
            ),
        ] {
            assert_eq!(
                mit(subjekt.clone()),
                Some(format!("{vorne}{erwartet}")),
                "{subjekt:?}"
            );
        }
        // CONTROL: what the spec allows passes, an algorithm name this verifier does not know included.
        for subjekt in [
            serde_json::json!([{"digest": {"sha256": "a".repeat(64)}}]),
            serde_json::json!([{"digest": {"x": "y"}}, {"name": "b", "digest": {"sha512": "b".repeat(128)}}]),
        ] {
            assert_eq!(mit(Some(subjekt.clone())), None, "{subjekt:?}");
        }
    }

    #[test]
    fn key_material_that_is_no_ed25519_key_is_no_key_not_an_error() {
        // PR 272, Codex round one: Python `signature.verify_ed25519` answers False for such bytes.
        let gut = base64::engine::general_purpose::STANDARD
            .decode(gueltiger_pubkey_b64())
            .expect("b64");
        assert!(ed25519_schluessel(&gut).is_some());
        assert!(ed25519_schluessel(&[0u8]).is_none(), "one byte is no key");
        assert!(
            ed25519_schluessel(&[0u8; 33]).is_none(),
            "33 bytes are no key"
        );
        // PRECONDITION: some 32-byte value is no point, so the case below can fail.
        let kein_punkt = (0u8..=255)
            .map(|b| [b; 32])
            .find(|k| VerifyingKey::from_bytes(k).is_err())
            .expect("no 32-byte pattern [b; 32] is refused as a point");
        assert!(ed25519_schluessel(&kein_punkt).is_none());
        // Python's order: the payload is read before the payloadType, so an envelope broken in both
        // places names the payload on both sides.
        let doppelt = serde_json::json!({"payloadType": "", "payload": 5, "signatures": []});
        assert_eq!(
            verify_dsse(&doppelt, &gueltiger_pubkey_b64(), None),
            Err("envelope has no string payload".to_string())
        );
        // The direct callers keep their error: `verify_dsse` still refuses a bad key loudly.
        let umschlag = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
                                          "signatures": [{"sig": "AA=="}]});
        assert!(verify_dsse(&umschlag, "AA==", None).is_err());
    }

    // Deep gate Z195 (L1-Z195-01..03): the same trust-anchor rule as Python
    // `signature.ed25519_trust_anchor_weakness`, over the same corpus as
    // tests/test_trust_anchor_keys_refused_on_every_surface.py.
    const P_LE: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];

    fn plus(mut a: [u8; 32], n: u8) -> [u8; 32] {
        let mut carry = n as u16;
        for b in a.iter_mut() {
            let s = *b as u16 + carry;
            *b = (s & 0xff) as u8;
            carry = s >> 8;
        }
        a
    }

    fn identitaet() -> [u8; 32] {
        let mut i = [0u8; 32];
        i[0] = 1;
        i
    }

    fn universal() -> [u8; 64] {
        let mut s = [0u8; 64];
        s[0] = 1; // R = identity, S = 0
        s
    }

    fn weak_corpus() -> Vec<([u8; 32], &'static str)> {
        let hx = |h: &str| -> [u8; 32] { hex::decode(h).expect("hex").try_into().expect("32") };
        let mut i2 = identitaet();
        i2[31] = 0x80;
        let mut p_minus_1 = P_LE;
        p_minus_1[0] = 0xec;
        vec![
            (identitaet(), "low-order"),
            (i2, "low-order"),
            (plus(P_LE, 1), "non-canonical"),
            (P_LE, "non-canonical"),
            ([0u8; 32], "low-order"),
            (p_minus_1, "low-order"),
            (
                hx("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
                "low-order",
            ),
            (
                hx("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
                "low-order",
            ),
            (
                hx("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
                "low-order",
            ),
            (
                hx("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
                "low-order",
            ),
            (
                hx("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
                "low-order",
            ),
            (plus(P_LE, 18), "non-canonical"),
        ]
    }

    #[test]
    fn precondition_the_forgery_is_live_against_dalek() {
        // Without this, every refusal below could come from a forgery that never verified.
        let vk = VerifyingKey::from_bytes(&identitaet()).expect("the identity decodes");
        for msg in [&b"x"[..], &b"another message"[..], &b""[..]] {
            assert!(vk.verify(msg, &Signature::from_bytes(&universal())).is_ok());
        }
    }

    /// Generated vectors (a fixed test seed, no real key; oracle: an independent RFC 8032 implementation).
    /// A mixed-order key A + T (T of order 8) with a signature its holder made by grinding the nonce until
    /// [k]T is the neutral element: the cofactorless equation holds and dalek's `verify` accepts it, so only
    /// the order-L rule refuses it. SPEC section 4a/4b and draft -14 section 3.2 step 3.
    const MIXED_PUB: &str = "42cd98cd328e51846ca6e9f04f8299eeaa5f8e81b54bbff69d5f22e6fb3138e6";
    const MIXED_SIG: &str = "ecdf578d74e10e388a629b393d64c542888e7ebf8440c77026495bd6559732081ccebbaf4c913c7451c0b8fdf5903b587d9cfcbe231a6f43f7d8bc8f36ff2b02";
    const HONEST_PUB: &str = "b9ffa330b47fec13af452af04972a1ea5cf9249b251b905a5e3b6795f7add3ee";
    const HONEST_SIG: &str = "31687bfa5995e39464a1bd5ffe7f09bd3394057632fe10f1832e7cda20e6ecb4c091b0326849d3e4405556fefca83508e8ee0977dc496ab815de7a79b26ae108";
    const HONEST_SIG_S_PLUS_L: &str = "31687bfa5995e39464a1bd5ffe7f09bd3394057632fe10f1832e7cda20e6ecb4ad65a68f82ace53c17f24da1dba2141de8ee0977dc496ab815de7a79b26ae118";
    const ORD2_PUB: &str = "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
    const ORD2_SIG: &str = "801f40eaaee1ef8723279a28b2cf4037b889dad222604678748b53ed0db0db920d00000000000000000000000000000000000000000000000000000000000000";
    const VECTOR_MSG: &str = "72757374207465737420766563746f72206d657373616765";
    /// R = the neutral element with the nonce 0 under the honest key: the cofactorless equation holds, and the draft
    /// (section 3.2 step 3) excludes the neutral element for the KEY only, so the check accepts it.
    const IDENTITY_R_SIG: &str = "010000000000000000000000000000000000000000000000000000000000000066ac0acee64caf45db51ec71ad42968c85d63817602928e39827b5318afa1f0b";

    fn h32(h: &str) -> [u8; 32] {
        hex::decode(h).expect("hex").try_into().expect("32")
    }

    fn h64(h: &str) -> [u8; 64] {
        hex::decode(h).expect("hex").try_into().expect("64")
    }

    #[test]
    fn the_one_check_accepts_a_normal_signature_and_refuses_the_small_order_class() {
        let msg = hex::decode(VECTOR_MSG).expect("hex");
        let honest = VerifyingKey::from_bytes(&h32(HONEST_PUB)).expect("honest key");
        assert!(ed25519_signatur_gilt(&honest, &msg, &h64(HONEST_SIG)));
        // S >= L: the same signature with S + L is refused although it is the same group element.
        assert!(!s_unter_l(&h64(HONEST_SIG_S_PLUS_L)));
        assert!(!ed25519_signatur_gilt(
            &honest,
            &msg,
            &h64(HONEST_SIG_S_PLUS_L)
        ));
        // The identity key with R = identity, S = 0 verifies for every message in dalek and not here.
        let identity = VerifyingKey::from_bytes(&identitaet()).expect("the identity decodes");
        for m in [&b"x"[..], &b"another message"[..], &b""[..]] {
            assert!(identity
                .verify(m, &Signature::from_bytes(&universal()))
                .is_ok());
            assert!(!ed25519_signatur_gilt(&identity, m, &universal()));
        }
        // A ground forgery under the point of order 2 (made with no private key, k a multiple of 2).
        let two = VerifyingKey::from_bytes(&h32(ORD2_PUB)).expect("order 2 decodes");
        assert!(two
            .verify(&msg, &Signature::from_bytes(&h64(ORD2_SIG)))
            .is_ok());
        assert!(!ed25519_signatur_gilt(&two, &msg, &h64(ORD2_SIG)));
        // Every weak encoding of the corpus is refused as a key, whatever the signature.
        for (key, _) in weak_corpus() {
            if let Ok(vk) = VerifyingKey::from_bytes(&key) {
                assert!(
                    !ed25519_signatur_gilt(&vk, &msg, &universal()),
                    "{}",
                    hex::encode(key)
                );
                assert!(
                    !ed25519_signatur_gilt(&vk, &msg, &h64(ORD2_SIG)),
                    "{}",
                    hex::encode(key)
                );
            }
        }
    }

    #[test]
    fn the_one_check_does_not_refuse_an_r_of_small_order_as_such() {
        let msg = hex::decode(VECTOR_MSG).expect("hex");
        let honest = VerifyingKey::from_bytes(&h32(HONEST_PUB)).expect("honest key");
        assert!(honest
            .verify(&msg, &Signature::from_bytes(&h64(IDENTITY_R_SIG)))
            .is_ok());
        assert!(ed25519_signatur_gilt(&honest, &msg, &h64(IDENTITY_R_SIG)));
        // a non-canonical R (y = p + 2, no small-order spelling) is refused whatever the equation says
        let mut sig = h64(IDENTITY_R_SIG);
        sig[..32].copy_from_slice(
            &[0xef]
                .iter()
                .chain([0xff; 30].iter())
                .chain([0x7f].iter())
                .copied()
                .collect::<Vec<u8>>(),
        );
        assert!(!ed25519_signatur_gilt(&honest, &msg, &sig));
    }

    #[test]
    fn the_one_check_refuses_a_mixed_order_key_that_dalek_accepts() {
        let msg = hex::decode(VECTOR_MSG).expect("hex");
        let mixed = VerifyingKey::from_bytes(&h32(MIXED_PUB)).expect("a mixed-order key decodes");
        // The cheap rule names nothing here; the rule a pin meets names it (the choice of 2026-12-18).
        assert_eq!(schwaeche_der_kodierung(&h32(MIXED_PUB)), None);
        assert_eq!(
            schwaeche_eines_vertrauensankers(&h32(MIXED_PUB)),
            Some("mixed-order")
        );
        assert!(!mixed.to_edwards().is_torsion_free());
        // Precondition: the forgery-free holder signature is live against dalek, so the refusal is the rule's.
        assert!(mixed
            .verify(&msg, &Signature::from_bytes(&h64(MIXED_SIG)))
            .is_ok());
        assert!(!ed25519_signatur_gilt(&mixed, &msg, &h64(MIXED_SIG)));
    }

    /// The eight points of the 8-torsion subgroup, as dalek reads them (it decodes a point of small order).
    /// Index 0 is the neutral element; the others are the seven T of the mixed-order keys A + T.
    fn torsion_encodings() -> Vec<[u8; 32]> {
        let mut vier_b = [0u8; 32];
        vier_b[31] = 0x80;
        vec![
            identitaet(),
            h32(ORD2_PUB),
            [0u8; 32],
            vier_b,
            h32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            h32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
            h32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
            h32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        ]
    }

    /// A + T as 32 bytes, with no arithmetic of this crate: dalek adds the two decoded points.
    fn plus_torsion(a: &[u8; 32], t: &[u8; 32]) -> [u8; 32] {
        let a = VerifyingKey::from_bytes(a).expect("a point").to_edwards();
        let t = VerifyingKey::from_bytes(t).expect("a point").to_edwards();
        (a + t).compress().to_bytes()
    }

    #[test]
    fn a_mixed_order_pin_is_named_by_the_rule_with_python_class_and_text() {
        // The seven mixed-order variants A + T (T not the neutral element) of two honest keys. The cheap rule
        // names none of them (a key of this class has y < p and no torsion y-value), the rule a pin meets does.
        let gut: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(gueltiger_pubkey_b64())
            .expect("b64")
            .try_into()
            .expect("32");
        let honest = [h32(HONEST_PUB), gut];
        let ts = torsion_encodings();
        for a in honest {
            for (i, t) in ts.iter().enumerate() {
                let k = plus_torsion(&a, t);
                if i == 0 {
                    // Negative control: A + neutral element is A itself.
                    assert_eq!(k, a);
                    continue;
                }
                assert_eq!(schwaeche_der_kodierung(&k), None, "{}", hex::encode(k));
                assert_eq!(
                    schwaeche_eines_vertrauensankers(&k),
                    Some("mixed-order"),
                    "{}",
                    hex::encode(k)
                );
                assert!(VerifyingKey::from_bytes(&k).is_ok(), "{}", hex::encode(k));
            }
        }
        // Negative controls: an honest key of order L passes, and a key that does not decode is no
        // mixed-order key: since 7.0.1 the rule names it "non-point".
        assert_eq!(schwaeche_eines_vertrauensankers(&h32(HONEST_PUB)), None);
        let kein_punkt = (2u8..=255)
            .map(|b| {
                let mut k = [0u8; 32];
                k[0] = b;
                k
            })
            .find(|k| VerifyingKey::from_bytes(k).is_err() && schwaeche_der_kodierung(k).is_none())
            .expect("a y below p that is no point");
        assert_eq!(
            schwaeche_eines_vertrauensankers(&kein_punkt),
            Some("non-point")
        );
        // The text is the Python text, word for word.
        assert_eq!(
            grund_der_schwaeche("mixed-order"),
            "a trusted key is a point of order L: a point of order L plus a point of small order lets its \
             holder sign under each of eight spellings of one key, so one party fills several seats"
        );
    }

    #[test]
    fn a_mixed_order_key_is_refused_as_a_policy_pin_an_attached_target_and_in_a_trust_pack() {
        let std = base64::engine::general_purpose::STANDARD;
        let mixed = h32(MIXED_PUB);
        // the pinned relation-signer key (policy), in Python's words
        let e = gepinnter_schluessel_pruefen(&std.encode(mixed), "relation_signer.supersedes")
            .expect_err("a mixed-order key was pinned");
        assert!(
            e.contains("is a mixed-order Ed25519 point")
                && e.contains(grund_der_schwaeche("mixed-order")),
            "{e}"
        );
        // negative control: the honest key of the same policy is pinned
        assert!(gepinnter_schluessel_pruefen(&std.encode(h32(HONEST_PUB)), "ctx").is_ok());
        // the key of an attached DSSE target
        assert!(ed25519_schluessel(&mixed).is_none());
        assert!(ed25519_schluessel(&h32(HONEST_PUB)).is_some());
        // a trust pack that holds one in any role is refused before a signature is counted
        let statement = serde_json::json!({"_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}], "predicate": {
            "keys": {"l1": {"publicKey": std.encode(mixed)}, "l2": {"publicKey": std.encode(h32(HONEST_PUB))}},
            "roles": {"root": {"keyIds": ["l1", "l2"], "threshold": 1}}}});
        let body = serde_json::to_vec(&statement).expect("json");
        let env = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
            "payload": std.encode(body),
            "signatures": [{"keyid": "l2", "sig": std.encode([0u8; 64])}]});
        let e = verify_trust_pack_threshold(&env).expect_err("a mixed-order key stood in a pack");
        assert!(
            e.contains("keys['l1']")
                && e.contains("mixed-order")
                && e.contains(grund_der_schwaeche("mixed-order")),
            "{e}"
        );
    }

    #[test]
    fn a_non_point_key_is_refused_as_policy_pin_dsse_key_attached_target_and_in_trust_pack() {
        // Review of the 7.0.1 candidate, round 1, finding 1: y = 2 (02 followed by 31 zero bytes) decodes to
        // no point, the cheap rule names nothing, and the pin load took it. Red before the fix: the rule
        // answered None and the relation-signer pin was loaded.
        let std = base64::engine::general_purpose::STANDARD;
        let mut kein = [0u8; 32];
        kein[0] = 2;
        assert!(VerifyingKey::from_bytes(&kein).is_err());
        assert_eq!(schwaeche_der_kodierung(&kein), None);
        assert_eq!(schwaeche_eines_vertrauensankers(&kein), Some("non-point"));
        let e = gepinnter_schluessel_pruefen(&std.encode(kein), "relation_signer.supersedes")
            .expect_err("a key that is no point was pinned");
        assert!(
            e.contains("is no point of the Ed25519 curve")
                && e.contains(grund_der_schwaeche("non-point")),
            "{e}"
        );
        // the caller's DSSE key: the envelope does not verify, where the decoding error ended the run (exit 2) before
        let dsse_env = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
            "signatures": [{"sig": std.encode([0u8; 64])}]});
        assert_eq!(verify_dsse(&dsse_env, &std.encode(kein), None), Ok(false));
        // the key of an attached DSSE target, and a trust pack that holds one
        assert!(ed25519_schluessel(&kein).is_none());
        let statement = serde_json::json!({"_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}], "predicate": {
            "keys": {"l1": {"publicKey": std.encode(kein)}, "l2": {"publicKey": std.encode(h32(HONEST_PUB))}},
            "roles": {"root": {"keyIds": ["l1", "l2"], "threshold": 1}}}});
        let body = serde_json::to_vec(&statement).expect("json");
        let env = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
            "payload": std.encode(body),
            "signatures": [{"keyid": "l2", "sig": std.encode([0u8; 64])}]});
        let e =
            verify_trust_pack_threshold(&env).expect_err("a key that is no point stood in a pack");
        assert!(
            e.contains("keys['l1']")
                && e.contains("non-point")
                && e.contains(grund_der_schwaeche("non-point")),
            "{e}"
        );
        // negative control: the honest key of the same policy is pinned
        assert!(gepinnter_schluessel_pruefen(&std.encode(h32(HONEST_PUB)), "ctx").is_ok());
        // The text is the Python text, word for word.
        assert_eq!(
            grund_der_schwaeche("non-point"),
            "a trusted key is a point of order L, and these 32 bytes decode to no point of the curve \
             (RFC 8032 section 5.1.3), so no signature verifies under them"
        );
    }

    #[test]
    fn every_weak_encoding_is_named_with_python_reason() {
        for (key, reason) in weak_corpus() {
            assert_eq!(
                schwaeche_eines_vertrauensankers(&key),
                Some(reason),
                "{}",
                hex::encode(key)
            );
        }
        let gut: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(gueltiger_pubkey_b64())
            .expect("b64")
            .try_into()
            .expect("32");
        assert_eq!(schwaeche_eines_vertrauensankers(&gut), None);
    }

    #[test]
    fn a_weak_key_verifies_no_envelope_and_no_attached_target() {
        // LIMIT, named and measured (gate run 2, iteration 3, R2I3B-05): without the rule, dalek accepts
        // `universal()` under 5 of the 12 entries (the three spellings of the identity, and the x-sign-set
        // spellings of the order-2 point and of one order-8 point), so for the other 7 this case would
        // stay green without the rule. What binds the rule for every entry is
        // `every_weak_encoding_is_named_with_python_reason` here and, with a live forgery per key,
        // tests/test_trust_anchor_keys_refused_on_every_surface.py::RustParity on the Python side.
        let env = serde_json::json!({"payloadType": "application/vnd.test", "payload": "e30=",
            "signatures": [{"sig": base64::engine::general_purpose::STANDARD.encode(universal())}]});
        for (key, _) in weak_corpus() {
            let b64 = base64::engine::general_purpose::STANDARD.encode(key);
            assert_eq!(
                verify_dsse(&env, &b64, None),
                Ok(false),
                "{}",
                hex::encode(key)
            );
            assert!(ed25519_schluessel(&key).is_none(), "{}", hex::encode(key));
        }
    }

    #[test]
    fn forged_root_signatures_under_weak_keys_meet_no_threshold() {
        let mut i2 = identitaet();
        i2[31] = 0x80;
        let std = base64::engine::general_purpose::STANDARD;
        let statement = serde_json::json!({"_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}], "predicate": {
            "keys": {"l1": {"publicKey": std.encode(identitaet())}, "l2": {"publicKey": std.encode(i2)}},
            "roles": {"root": {"keyIds": ["l1", "l2"], "threshold": 2}}}});
        let body = serde_json::to_vec(&statement).expect("json");
        let sig = std.encode(universal());
        let env = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
            "payload": std.encode(body),
            "signatures": [{"keyid": "l1", "sig": sig}, {"keyid": "l2", "sig": sig}]});
        // The pack is refused before any signature is counted, as Python's validator refuses it.
        let e = verify_trust_pack_threshold(&env)
            .expect_err("two encodings of the identity were counted toward a threshold");
        assert!(e.contains("keys['l1']") && e.contains("low-order"), "{e}");
    }

    #[test]
    fn a_weak_key_in_any_role_refuses_the_pack() {
        // Lens 2 (L2-PK-01): a weak key outside the root role, next to a root the slice would accept.
        let std = base64::engine::general_purpose::STANDARD;
        let statement = serde_json::json!({"_type": INTOTO_STATEMENT_TYPE,
            "subject": [{"digest": {"sha256": "0".repeat(64)}}], "predicate": {
            "keys": {"r1": {"publicKey": gueltiger_pubkey_b64()},
                     "dm1": {"publicKey": std.encode([0u8; 32])}},
            "roles": {"root": {"keyIds": ["r1"], "threshold": 1},
                      "decisionMakers": {"keyIds": ["dm1"], "threshold": 1}}}});
        let body = serde_json::to_vec(&statement).expect("json");
        let env = serde_json::json!({"payloadType": "application/vnd.in-toto+json",
            "payload": std.encode(body), "signatures": [{"keyid": "r1", "sig": "AA=="}]});
        let e = verify_trust_pack_threshold(&env).expect_err("a pack with a weak key was judged");
        assert!(e.contains("keys['dm1']") && e.contains("low-order"), "{e}");
    }

    #[test]
    fn a_weak_sd_jwt_issuer_key_authenticates_nothing() {
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let std = base64::engine::general_purpose::STANDARD;
        let kopf = url.encode(br#"{"alg":"EdDSA"}"#);
        let inhalt = url.encode(br#"{"x":1}"#);
        let compact = format!("{kopf}.{inhalt}.{}~", url.encode(universal()));
        let sd = serde_json::json!({"compact": compact,
                                    "issuer_public_key_b64": std.encode(identitaet())});
        assert_eq!(
            verify_sdjwt_issuer(&sd, &serde_json::Value::Null, ""),
            Ok(false)
        );
    }

    #[test]
    fn the_relations_section_is_judged_like_load_policy() {
        // Measured 2026-09-26: an unknown relation_signer mode was read as "no rule", exit 0,
        // where Python refuses the policy (exit 2). Positive control first.
        let gut = _policy(
            r#"{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","relations":{
                "relation_signer":{"supersedes":{"mode":"same-key"}},
                "require_relation_target":{"supersedes":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}}}"#,
        );
        assert!(
            policy_huelle_pruefen(&gut).is_ok(),
            "a valid section was refused"
        );
        for (rel, fragment) in [
            (
                r#"{"relation_signer":{"supersedes":{"mode":"bogus"}}}"#,
                "mode must be one of",
            ),
            (
                r#"{"relation_signer":{"supersedes":{"mode":"pinned","keys":["AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}}}"#,
                "low-order",
            ),
            (
                r#"{"relation_signer":{"supersedes":{"mode":"pinned","keys":[]}}}"#,
                "non-empty 'keys'",
            ),
            (
                r#"{"relation_signer":{"replaces":{"mode":"same-key"}}}"#,
                "not a relation name",
            ),
            (r#"{"reject_superseded":"false"}"#, "must be a boolean"),
            (
                r#"{"require_relation_target":{"supersedes":[]}}"#,
                "must not be an empty list",
            ),
        ] {
            let pol = _policy(&format!(
                r#"{{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","relations":{rel}}}"#
            ));
            let e = policy_huelle_pruefen(&pol).expect_err(rel);
            assert!(e.contains(fragment), "{rel}: {e}");
        }
    }

    #[test]
    fn python_repr_is_pythons() {
        // The expected strings are what CPython 3.10 printed for `repr(s)` on 2026-09-26 (gate run 1
        // on bb231dbf, 224-1A-02 / 224-1B-02: the first version wrote `'{s}'` and serde's JSON).
        for (s, erwartet) in [
            ("extra", "'extra'"),
            ("it's", "\"it's\""),
            ("say \"x\"", "'say \"x\"'"),
            ("both ' and \"", "'both \\' and \"'"),
            ("back\\slash", "'back\\\\slash'"),
            ("tab\there", "'tab\\there'"),
            ("\u{e9}", "'\u{e9}'"),
            ("\u{7f}", "'\\x7f'"),
            ("\u{a0}", "'\\xa0'"),
        ] {
            assert_eq!(py_str_repr(s), erwartet, "{s:?}");
        }
        // reprlib with maxstring 256 (budget._BoundedRepr): 126 characters, `...`, 127 characters.
        let r = py_render_str(&"k".repeat(300));
        assert_eq!(r.chars().count(), 256, "{r}");
        assert_eq!(r, format!("'{}...{}'", "k".repeat(125), "k".repeat(126)));
        assert_eq!(py_schluesselliste(&["zz", "aa"]), "[\"'aa'\", \"'zz'\"]");
        assert_eq!(
            py_repr(Some(&serde_json::json!(["x", null, true, {"a": 1}]))),
            "['x', None, True, {'a': 1}]"
        );
    }

    #[test]
    fn the_hull_is_judged_before_any_value_as_in_python() {
        // Gate run 1 on bb231dbf, lens A (224-1A-01): a bad mode in the first rule and an unknown field
        // in the second. Python's hull pass names the unknown field; this reader named the mode.
        let pol = _policy(
            r#"{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","relations":{
                "relation_signer":{"supersedes":{"mode":"bogus"},"revises":{"mode":"same-key","extra":1}}}}"#,
        );
        let e = policy_huelle_pruefen(&pol).expect_err("two defects, no refusal");
        assert_eq!(
            e,
            "unknown field(s) in relations.relation_signer[revises]: [\"'extra'\"] (trust policy is \
             fail-closed)"
        );
        // and a hull defect in another section before a value defect in relations
        let pol = _policy(
            r#"{"schema":"proofbundle/trust-policy/v0.2","policy_id":"p","signature":{"zz":1},
                "relations":{"reject_superseded":"false"}}"#,
        );
        let e = policy_huelle_pruefen(&pol).expect_err("two defects, no refusal");
        assert!(e.starts_with("unknown field(s) in signature"), "{e}");
    }

    #[test]
    fn an_integral_double_outside_ijson_has_no_content_root_as_in_python() {
        // Pull request 570, Codex thread 4717077816 (P1): Python's object path of `statement_content_root`
        // refuses these values in `canonicalize_statement`; this verifier gave a root. The parser reads
        // each float literal, as `loads_strict` does; only the canonicalization refuses.
        for roh in [
            r#"{"v":9007199254740992.0}"#,
            r#"{"v":-9007199254740992.0}"#,
            r#"{"v":295147905179352825856.0}"#,
            r#"{"v":1e20}"#,
            r#"{"a":[{"v":9007199254740992.0}]}"#,
        ] {
            let v = wert(roh).expect("the parser reads the float literal");
            let e = content_root_hex(&v).expect_err(roh);
            assert!(e.contains("I-JSON"), "{roh}: {e}");
        }
        // THE COUNTER-DIRECTION: the bound itself, 1e21 (written with an exponent), a fraction, -0.0
        // and an integer inside the range keep their root.
        for roh in [
            r#"{"v":9007199254740991.0}"#,
            r#"{"v":1e21}"#,
            r#"{"v":1.5}"#,
            r#"{"v":-0.0}"#,
            r#"{"v":9007199254740991}"#,
        ] {
            let v = wert(roh).expect("parsed");
            assert!(content_root_hex(&v).is_ok(), "{roh}");
        }
    }

    #[test]
    fn ein_doppelter_schluessel_wird_weiter_abgewiesen() {
        // Eine bestehende Eigenschaft, die das neue Budget nicht beschaedigt haben darf.
        assert!(
            wert(r#"{"a":1,"a":2}"#).is_err(),
            "der Duplikat-Schluessel geht jetzt durch"
        );
    }
}
