//! JSON Schema validation for tool input.
//!
//! Models produce approximate JSON. A tool that receives the wrong shape must
//! fail with a precise, actionable message before it touches the filesystem,
//! the network or a process. This validator implements the subset of JSON
//! Schema the harness emits: `type` (including unions), `properties`,
//! `required`, `additionalProperties`, `items`, `enum`, `const`, `pattern`,
//! `minLength`/`maxLength`, `minimum`/`maximum`, `minItems`/`maxItems`,
//! `allOf`/`anyOf`/`oneOf`.
//!
//! Unknown keywords are ignored, matching JSON Schema's extensibility rule.

use regex::Regex;
use serde_json::Value;

use crate::error::{HarnessError, Result};

/// Validate `value` against `schema`, returning a structured error naming the
/// first violation and its JSON path.
pub fn validate(schema: &Value, value: &Value, tool: &str) -> Result<()> {
    let mut violations = Vec::new();
    check(schema, value, "$", &mut violations);
    if violations.is_empty() {
        return Ok(());
    }
    Err(HarnessError::ToolInput {
        tool: tool.to_string(),
        message: violations.join("; "),
    })
}

fn check(schema: &Value, value: &Value, path: &str, violations: &mut Vec<String>) {
    if !violations.is_empty() {
        return;
    }
    let object = match schema {
        Value::Object(object) => object,
        // Boolean schemas: true accepts anything, false accepts nothing.
        Value::Bool(true) => return,
        Value::Bool(false) => {
            violations.push(format!("{path}: no value is permitted here"));
            return;
        }
        _ => return,
    };

    if let Some(type_value) = object.get("type")
        && !type_matches(type_value, value)
    {
        violations.push(format!(
            "{path}: expected {}, found {}",
            describe_type(type_value),
            describe_value(value)
        ));
        return;
    }

    if let Some(constant) = object.get("const")
        && constant != value
    {
        violations.push(format!(
            "{path}: must equal {}",
            truncate(&constant.to_string())
        ));
        return;
    }

    if let Some(Value::Array(options)) = object.get("enum")
        && !options.iter().any(|option| option == value)
    {
        let rendered = options
            .iter()
            .map(|option| truncate(&option.to_string()))
            .collect::<Vec<_>>()
            .join(", ");
        violations.push(format!("{path}: must be one of [{rendered}]"));
        return;
    }

    if let Some(Value::Array(branches)) = object.get("allOf") {
        for branch in branches {
            check(branch, value, path, violations);
            if !violations.is_empty() {
                return;
            }
        }
    }

    if let Some(Value::Array(branches)) = object.get("anyOf") {
        let mut matched = false;
        for branch in branches {
            let mut local = Vec::new();
            check(branch, value, path, &mut local);
            if local.is_empty() {
                matched = true;
                break;
            }
        }
        if !matched {
            violations.push(format!("{path}: value does not match any permitted shape"));
            return;
        }
    }

    if let Some(Value::Array(branches)) = object.get("oneOf") {
        let mut matches = 0;
        for branch in branches {
            let mut local = Vec::new();
            check(branch, value, path, &mut local);
            if local.is_empty() {
                matches += 1;
            }
        }
        if matches != 1 {
            violations.push(format!(
                "{path}: expected exactly one matching shape, found {matches}"
            ));
            return;
        }
    }

    match value {
        Value::Object(map) => check_object(object, map, path, violations),
        Value::Array(items) => check_array(object, items, path, violations),
        Value::String(text) => check_string(object, text, path, violations),
        Value::Number(number) => check_number(object, number, path, violations),
        _ => {}
    }
}

fn check_object(
    schema: &serde_json::Map<String, Value>,
    map: &serde_json::Map<String, Value>,
    path: &str,
    violations: &mut Vec<String>,
) {
    if let Some(Value::Array(required)) = schema.get("required") {
        for name in required.iter().filter_map(Value::as_str) {
            if !map.contains_key(name) {
                violations.push(format!("{path}: missing required property `{name}`"));
                if !violations.is_empty() {
                    return;
                }
            }
        }
    }
    let properties = schema.get("properties").and_then(Value::as_object);
    if let Some(properties) = properties {
        for (name, sub_schema) in properties {
            if let Some(sub_value) = map.get(name) {
                check(sub_schema, sub_value, &format!("{path}.{name}"), violations);
                if !violations.is_empty() {
                    return;
                }
            }
        }
    }
    match schema.get("additionalProperties") {
        Some(Value::Bool(false)) => {
            if let Some(properties) = properties {
                for key in map.keys() {
                    if !properties.contains_key(key) {
                        violations.push(format!("{path}: unexpected property `{key}`"));
                        return;
                    }
                }
            }
        }
        Some(Value::Object(sub_schema)) => {
            if let Some(properties) = properties {
                for (key, sub_value) in map {
                    if !properties.contains_key(key) {
                        check(
                            &Value::Object(sub_schema.clone()),
                            sub_value,
                            &format!("{path}.{key}"),
                            violations,
                        );
                        if !violations.is_empty() {
                            return;
                        }
                    }
                }
            }
        }
        _ => {}
    }
    if let Some(max) = schema.get("maxProperties").and_then(Value::as_u64)
        && map.len() as u64 > max
    {
        violations.push(format!("{path}: at most {max} properties are allowed"));
    }
    if let Some(min) = schema.get("minProperties").and_then(Value::as_u64)
        && (map.len() as u64) < min
    {
        violations.push(format!("{path}: at least {min} properties are required"));
    }
}

fn check_array(
    schema: &serde_json::Map<String, Value>,
    items: &[Value],
    path: &str,
    violations: &mut Vec<String>,
) {
    if let Some(min) = schema.get("minItems").and_then(Value::as_u64)
        && (items.len() as u64) < min
    {
        violations.push(format!("{path}: at least {min} items are required"));
        return;
    }
    if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
        && items.len() as u64 > max
    {
        violations.push(format!("{path}: at most {max} items are allowed"));
        return;
    }
    if let Some(item_schema) = schema.get("items") {
        for (index, item) in items.iter().enumerate() {
            check(item_schema, item, &format!("{path}[{index}]"), violations);
            if !violations.is_empty() {
                return;
            }
        }
    }
}

fn check_string(
    schema: &serde_json::Map<String, Value>,
    text: &str,
    path: &str,
    violations: &mut Vec<String>,
) {
    let length = text.chars().count() as u64;
    if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
        && length < min
    {
        violations.push(format!("{path}: must be at least {min} characters"));
        return;
    }
    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
        && length > max
    {
        violations.push(format!("{path}: must be at most {max} characters"));
        return;
    }
    if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
        match Regex::new(pattern) {
            Ok(regex) => {
                if !regex.is_match(text) {
                    violations.push(format!("{path}: must match `{pattern}`"));
                }
            }
            Err(_) => {
                // An invalid pattern in a tool schema is a programming error in
                // the tool, not a caller error; do not block the call on it.
            }
        }
    }
}

fn check_number(
    schema: &serde_json::Map<String, Value>,
    number: &serde_json::Number,
    path: &str,
    violations: &mut Vec<String>,
) {
    let Some(value) = number.as_f64() else {
        violations.push(format!("{path}: number is out of range"));
        return;
    };
    if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
        && value < min
    {
        violations.push(format!("{path}: must be at least {min}"));
        return;
    }
    if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
        && value > max
    {
        violations.push(format!("{path}: must be at most {max}"));
        return;
    }
    if let Some(min) = schema.get("exclusiveMinimum").and_then(Value::as_f64)
        && value <= min
    {
        violations.push(format!("{path}: must be greater than {min}"));
        return;
    }
    if let Some(max) = schema.get("exclusiveMaximum").and_then(Value::as_f64)
        && value >= max
    {
        violations.push(format!("{path}: must be less than {max}"));
    }
}

fn type_matches(type_value: &Value, value: &Value) -> bool {
    match type_value {
        Value::String(name) => single_type_matches(name, value),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| single_type_matches(name, value)),
        _ => true,
    }
}

fn single_type_matches(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value
            .as_f64()
            .map(|number| number.fract() == 0.0)
            .unwrap_or(false),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => true,
    }
}

fn describe_type(type_value: &Value) -> String {
    match type_value {
        Value::String(name) => name.clone(),
        Value::Array(names) => names
            .iter()
            .map(|name| name.as_str().unwrap_or("unknown").to_string())
            .collect::<Vec<_>>()
            .join(" or "),
        _ => "a valid value".to_string(),
    }
}

fn describe_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(_) => "boolean".to_string(),
        Value::Number(_) => "number".to_string(),
        Value::String(_) => "string".to_string(),
        Value::Array(_) => "array".to_string(),
        Value::Object(_) => "object".to_string(),
    }
}

fn truncate(text: &str) -> String {
    if text.chars().count() <= 60 {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(60).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": ["overwrite", "append", "create_new"]},
                "depth": {"type": "integer", "minimum": 1, "maximum": 10},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
                "force": {"type": "boolean"}
            },
            "required": ["path"],
            "additionalProperties": false
        })
    }

    #[test]
    fn accepts_valid_input() {
        let value =
            json!({"path": "a.txt", "mode": "append", "depth": 3, "tags": ["x"], "force": true});
        assert!(validate(&schema(), &value, "fs.write").is_ok());
    }

    #[test]
    fn reports_missing_required_property() {
        let err = validate(&schema(), &json!({}), "fs.write").expect_err("missing");
        match err {
            HarnessError::ToolInput { message, .. } => {
                assert!(message.contains("missing required property `path`"));
            }
            other => panic!("unexpected: {other}"),
        }
    }

    #[test]
    fn reports_wrong_type_with_path() {
        let err = validate(&schema(), &json!({"path": 5}), "fs.write").expect_err("type");
        let message = format!("{err}");
        assert!(message.contains("$.path"));
        assert!(message.contains("expected string"));
    }

    #[test]
    fn rejects_unknown_properties() {
        let err =
            validate(&schema(), &json!({"path": "a", "extra": 1}), "fs.write").expect_err("extra");
        assert!(format!("{err}").contains("unexpected property `extra`"));
    }

    #[test]
    fn enforces_enum_bounds_and_lengths() {
        assert!(validate(&schema(), &json!({"path": "a", "mode": "nope"}), "t").is_err());
        assert!(validate(&schema(), &json!({"path": "a", "depth": 0}), "t").is_err());
        assert!(validate(&schema(), &json!({"path": "a", "depth": 11}), "t").is_err());
        assert!(validate(&schema(), &json!({"path": ""}), "t").is_err());
        assert!(
            validate(
                &schema(),
                &json!({"path": "a", "tags": ["a", "b", "c", "d"]}),
                "t"
            )
            .is_err()
        );
    }

    #[test]
    fn supports_unions_and_string_patterns() {
        let schema = json!({
            "type": "object",
            "properties": {
                "id": {"type": ["string", "null"], "pattern": "^[a-z0-9_-]+$"}
            }
        });
        assert!(validate(&schema, &json!({"id": null}), "t").is_ok());
        assert!(validate(&schema, &json!({"id": "ok-1"}), "t").is_ok());
        assert!(validate(&schema, &json!({"id": "BAD"}), "t").is_err());
    }

    #[test]
    fn supports_anyof_and_oneof() {
        let any = json!({"anyOf": [{"type": "string"}, {"type": "integer"}]});
        assert!(validate(&any, &json!("x"), "t").is_ok());
        assert!(validate(&any, &json!(3), "t").is_ok());
        assert!(validate(&any, &json!(true), "t").is_err());

        let one = json!({"oneOf": [{"type": "integer"}, {"type": "number"}]});
        assert!(validate(&one, &json!(3), "t").is_err());
        assert!(validate(&one, &json!(3.5), "t").is_ok());
    }

    #[test]
    fn const_and_array_item_paths_are_reported() {
        let schema = json!({"type": "object", "properties": {"kind": {"const": "finding"}}});
        assert!(validate(&schema, &json!({"kind": "other"}), "t").is_err());
        let schema = json!({"type": "array", "items": {"type": "string"}});
        let err = validate(&schema, &json!(["a", 2]), "t").expect_err("item");
        assert!(format!("{err}").contains("$[1]"));
    }
}
