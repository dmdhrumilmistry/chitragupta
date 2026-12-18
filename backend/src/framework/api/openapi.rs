//! OpenAPI 3 schema generated from the model registry (DRF's
//! `get_schema_view`), plus the task endpoints.

use serde_json::{Map, Value, json};

use crate::framework::app::App;
use crate::framework::orm::meta::{Field, FieldKind, ModelMeta};

fn field_schema(app: &App, f: &Field, expanded: bool) -> Value {
    let mut s = match &f.kind {
        FieldKind::ObjectId => {
            json!({"type": "string", "readOnly": true, "pattern": "^[0-9a-f]{24}$"})
        }
        FieldKind::Char { max_length } => json!({"type": "string", "maxLength": max_length}),
        FieldKind::Text => json!({"type": "string"}),
        FieldKind::Url { max_length } => {
            json!({"type": "string", "format": "uri", "maxLength": max_length})
        }
        FieldKind::Email { max_length } => {
            json!({"type": "string", "format": "email", "maxLength": max_length})
        }
        FieldKind::Bool => json!({"type": "boolean"}),
        FieldKind::Int => json!({"type": "integer"}),
        FieldKind::Float => json!({"type": "number", "format": "double"}),
        FieldKind::DateTime => json!({"type": "string", "format": "date-time"}),
        FieldKind::Json => json!({}),
        FieldKind::IpAddr => json!({"type": "string", "format": "ip"}),
        FieldKind::StringList => json!({"type": "array", "items": {"type": "string"}}),
        FieldKind::ForeignKey { to, .. } => {
            if expanded {
                let name = app
                    .registry
                    .get(to)
                    .map(|m| schema_name(m))
                    .unwrap_or_default();
                json!({"allOf": [{"$ref": format!("#/components/schemas/{name}")}], "description": "Nested object in responses; send its id when writing."})
            } else {
                json!({"type": "string", "description": "Id of the related object."})
            }
        }
    };
    let o = s.as_object_mut().unwrap();
    if let Some(c) = f.choices {
        o.insert(
            "enum".into(),
            json!(c.iter().map(|(v, _)| v).collect::<Vec<_>>()),
        );
    }
    if f.null {
        o.insert("nullable".into(), json!(true));
    }
    if !f.editable {
        o.insert("readOnly".into(), json!(true));
    }
    if !f.help_text.is_empty() {
        o.insert("description".into(), json!(f.help_text));
    }
    s
}

fn schema_name(m: &ModelMeta) -> String {
    m.verbose_name
        .split_whitespace()
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

pub fn schema(app: &App, prefix: &str, extra_paths: Map<String, Value>) -> Value {
    let mut paths = Map::new();
    let mut schemas = Map::new();
    let models: Vec<_> = app
        .registry
        .all()
        .filter(|m| m.api.route.is_some())
        .collect();
    for m in &models {
        let name = schema_name(m);
        let mut props = Map::new();
        let mut required = Vec::new();
        for f in &m.fields {
            if f.hidden || m.api.exclude.contains(&f.name) {
                continue;
            }
            props.insert(
                f.name.to_string(),
                field_schema(app, f, m.api.expand.contains(&f.name)),
            );
            if f.required() {
                required.push(f.name);
            }
        }
        schemas.insert(
            name.clone(),
            json!({"type": "object", "properties": props, "required": required}),
        );
        let route = m.api.route.unwrap();
        let tag = m.verbose_name_plural.clone();
        let obj = json!({"$ref": format!("#/components/schemas/{name}")});
        let mut params = vec![
            json!({"name": "page", "in": "query", "schema": {"type": "integer"}}),
            json!({"name": "page_size", "in": "query", "schema": {"type": "integer"}}),
            json!({"name": "ordering", "in": "query", "schema": {"type": "string"}}),
        ];
        if !m.admin.search_fields.is_empty() {
            params.push(json!({"name": "search", "in": "query", "schema": {"type": "string"}}));
        }
        for f in &m.api.filter_fields {
            params.push(json!({"name": f, "in": "query", "schema": {"type": "string"}}));
        }
        paths.insert(
            format!("{prefix}/{route}/"),
            json!({
                "get": {
                    "operationId": format!("list_{}", m.model_name),
                    "tags": [tag],
                    "parameters": params,
                    "responses": {"200": {"description": "", "content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {
                            "count": {"type": "integer"},
                            "next": {"type": "string", "nullable": true},
                            "previous": {"type": "string", "nullable": true},
                            "results": {"type": "array", "items": obj}
                        }
                    }}}}}
                },
                "post": {
                    "operationId": format!("create_{}", m.model_name),
                    "tags": [tag],
                    "requestBody": {"content": {"application/json": {"schema": obj}}},
                    "responses": {"201": {"description": "", "content": {"application/json": {"schema": obj}}}}
                }
            }),
        );
        let id =
            json!([{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]);
        paths.insert(
            format!("{prefix}/{route}/{{id}}/"),
            json!({
                "get": {"operationId": format!("retrieve_{}", m.model_name), "tags": [tag], "parameters": id,
                        "responses": {"200": {"description": "", "content": {"application/json": {"schema": obj}}}}},
                "put": {"operationId": format!("update_{}", m.model_name), "tags": [tag], "parameters": id,
                        "requestBody": {"content": {"application/json": {"schema": obj}}},
                        "responses": {"200": {"description": "", "content": {"application/json": {"schema": obj}}}}},
                "patch": {"operationId": format!("partial_update_{}", m.model_name), "tags": [tag], "parameters": id,
                          "requestBody": {"content": {"application/json": {"schema": obj}}},
                          "responses": {"200": {"description": "", "content": {"application/json": {"schema": obj}}}}},
                "delete": {"operationId": format!("destroy_{}", m.model_name), "tags": [tag], "parameters": id,
                           "responses": {"204": {"description": ""}}}
            }),
        );
        if m.admin.notes {
            let note = json!({"type": "object", "properties": {
                "id": {"type": "string"}, "author": {"type": "string"},
                "author_id": {"type": "string", "nullable": true}, "text": {"type": "string"},
                "created_at": {"type": "string", "format": "date-time"}, "created": {"type": "string"}}});
            paths.insert(
                format!("{prefix}/{route}/{{id}}/notes/"),
                json!({
                    "get": {"operationId": format!("list_{}_notes", m.model_name), "tags": [tag], "parameters": id,
                            "responses": {"200": {"description": "The notes, oldest first.", "content": {"application/json": {"schema": {"type": "array", "items": note}}}}}},
                    "post": {"operationId": format!("add_{}_note", m.model_name), "tags": [tag], "parameters": id,
                             "requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["text"], "properties": {"text": {"type": "string", "maxLength": crate::framework::notes::MAX_LEN}}}}}},
                             "responses": {"201": {"description": "", "content": {"application/json": {"schema": note}}}}}
                }),
            );
        }
    }
    paths.extend(extra_paths);
    json!({
        "openapi": "3.0.3",
        "info": {"title": "Chitragupta API", "version": env!("CARGO_PKG_VERSION")},
        "paths": paths,
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "basicAuth": {"type": "http", "scheme": "basic"},
                "tokenAuth": {"type": "apiKey", "in": "header", "name": "Authorization", "description": "`Token <key>` or `Bearer <key>`"},
                "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "sessionid"}
            }
        },
        "security": [{"basicAuth": []}, {"tokenAuth": []}, {"cookieAuth": []}]
    })
}
