//! Checks values against the JSON schemas that the gateway and every SDK share.

use std::fs;
use std::path::Path;

use serde_json::{json, Value};

const EVENT_SCHEMA: &str = "stream-event.schema.json";

fn read(file: &str) -> Value {
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../spec");
    let text = fs::read_to_string(spec.join(file)).expect("a spec file");
    serde_json::from_str(&text).expect("valid JSON")
}

fn schema(file: &str) -> Value {
    read(&format!("schemas/{file}"))
}

pub fn assert_stream_event(event: &Value) {
    if let Err(reason) = check(EVENT_SCHEMA, &schema(EVENT_SCHEMA), event) {
        panic!("{reason}: {event}");
    }
}

/// Knows only the keywords that the schemas use, and panics at any other.
fn check(file: &str, rules: &Value, value: &Value) -> Result<(), String> {
    let list = |rule: &Value| rule.as_array().expect("a list").clone();
    let property = |name: &Value| value.get(name.as_str().expect("a name"));
    for (keyword, rule) in rules.as_object().expect("a schema") {
        let holds = match keyword.as_str() {
            "$schema" | "$id" | "$defs" | "title" | "description" => true,
            "$ref" => {
                let target = rule.as_str().expect("a reference");
                let (name, pointer) = target.split_once('#').unwrap_or((target, ""));
                let file = name.strip_prefix("./").unwrap_or(file);
                let target = schema(file);
                check(file, target.pointer(pointer).expect("a target"), value)?;
                true
            }
            "oneOf" => {
                let fits = |option: &Value| check(file, option, value).is_ok();
                list(rule).iter().filter(|option| fits(option)).count() == 1
            }
            "type" if rule.is_array() => list(rule).iter().any(|name| is_a(name, value)),
            "type" => is_a(rule, value),
            "const" => value == rule,
            "enum" => list(rule).contains(value),
            "minimum" => value.as_f64() >= rule.as_f64(),
            "maximum" => value.as_f64() <= rule.as_f64(),
            "minLength" => value.as_str().map(|text| text.len() as u64) >= rule.as_u64(),
            "required" => list(rule).iter().all(|name| property(name).is_some()),
            "properties" => {
                for (name, rules) in rule.as_object().expect("properties") {
                    if let Some(value) = value.get(name) {
                        check(file, rules, value).map_err(|reason| format!("{name}: {reason}"))?;
                    }
                }
                true
            }
            "additionalProperties" => {
                assert_eq!(rule, false);
                let known = rules["properties"].as_object().expect("properties");
                let fields = value.as_object().into_iter().flatten();
                fields.into_iter().all(|(name, _)| known.contains_key(name))
            }
            other => panic!("unknown keyword {other}"),
        };
        if !holds {
            return Err(format!("breaks {keyword}"));
        }
    }
    Ok(())
}

fn is_a(name: &Value, value: &Value) -> bool {
    match name.as_str().expect("a type") {
        "object" => value.is_object(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64(),
        "null" => value.is_null(),
        other => panic!("unknown type {other}"),
    }
}

#[test]
fn the_checker_accepts_the_golden_events_and_refuses_broken_ones() {
    let mut golden = 0;
    for file in ["streaming-events.json", "cancellation.json"] {
        for case in read(&format!("vectors/{file}"))["cases"]
            .as_array()
            .expect("cases")
        {
            for event in case["events"].as_array().into_iter().flatten() {
                assert_stream_event(event);
                golden += 1;
            }
        }
    }
    assert!(golden > 10, "{golden}");

    let good = json!({"type": "error", "timestampMs": 1, "elapsedMs": 1, "provider": "claude",
        "model": "m", "error": {"code": "timeout", "message": "late", "retryable": true}});
    assert_stream_event(&good);
    for (pointer, bad) in [
        ("/type", json!("failure")),
        ("/timestampMs", json!(-1)),
        ("/provider", json!("other")),
        ("/model", json!("")),
        ("/error/code", json!("runaway")),
        ("/error/retryable", json!("yes")),
        ("/error", json!({"code": "timeout", "message": "late"})),
        (
            "/error",
            json!({"code": "timeout", "message": "late", "retryable": true, "x": 1}),
        ),
    ] {
        let mut event = good.clone();
        *event.pointer_mut(pointer).expect("a field") = bad;
        let result = check(EVENT_SCHEMA, &schema(EVENT_SCHEMA), &event);
        assert!(result.is_err(), "{event}");
    }
}
