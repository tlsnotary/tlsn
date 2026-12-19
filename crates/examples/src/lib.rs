use std::fmt;

// Maximum number of bytes that can be sent from prover to server.
pub const MAX_SENT_DATA: usize = 1 << 12;
// Maximum number of bytes that can be received by prover from server.
pub const MAX_RECV_DATA: usize = 1 << 14;

#[derive(clap::ValueEnum, Clone, Default, Debug)]
pub enum ExampleType {
    #[default]
    Json,
    Html,
    Authenticated,
}

impl fmt::Display for ExampleType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

pub fn get_file_path(example_type: &ExampleType, content_type: &str) -> String {
    let example_type = example_type.to_string().to_ascii_lowercase();
    format!("example-{example_type}.{content_type}.tlsn")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::ValueEnum;

    #[test]
    fn file_path_uses_lowercase_example_type_and_content_type() {
        assert_eq!(
            get_file_path(&ExampleType::Json, "attestation"),
            "example-json.attestation.tlsn"
        );
        assert_eq!(
            get_file_path(&ExampleType::Html, "presentation"),
            "example-html.presentation.tlsn"
        );
        assert_eq!(
            get_file_path(&ExampleType::Authenticated, "secrets"),
            "example-authenticated.secrets.tlsn"
        );
    }

    #[test]
    fn example_type_default_and_display() {
        assert!(matches!(ExampleType::default(), ExampleType::Json));
        assert_eq!(ExampleType::Json.to_string(), "Json");
        assert_eq!(ExampleType::Html.to_string(), "Html");
        assert_eq!(ExampleType::Authenticated.to_string(), "Authenticated");
    }

    #[test]
    fn example_type_cli_values() {
        assert!(matches!(
            ExampleType::from_str("json", true).unwrap(),
            ExampleType::Json
        ));
        assert!(matches!(
            ExampleType::from_str("html", true).unwrap(),
            ExampleType::Html
        ));
        assert!(matches!(
            ExampleType::from_str("authenticated", true).unwrap(),
            ExampleType::Authenticated
        ));
        assert!(ExampleType::from_str("unknown", true).is_err());
    }
}
