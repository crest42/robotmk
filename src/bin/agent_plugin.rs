use camino::Utf8PathBuf;
use clap::Parser;
use robotmk::{
    config::Config,
    lock::Locker,
    results::ConfigSection,
    results::results_directory,
    section::{Host, Section, read},
};
use serde_json::Value;
use std::env::{VarError, var};
use std::fs::read_to_string;
use std::io;

#[derive(Parser)]
#[command(about = "Robotmk agent plugin.", version)]
struct Args {
    /// Configuration file path.
    #[clap(name = "CONFIG_PATH")]
    pub config_path: Option<Utf8PathBuf>,
}

fn determine_config_path(arg: Option<Utf8PathBuf>) -> Result<Utf8PathBuf, String> {
    Ok(arg.unwrap_or(config_path_from_env()?))
}

fn config_path_from_env() -> Result<Utf8PathBuf, String> {
    let config_dir = match var("MK_CONFDIR") {
        Ok(path) => path,
        #[cfg(unix)]
        Err(VarError::NotPresent) => "/etc/check_mk".into(),
        #[cfg(windows)]
        Err(VarError::NotPresent) => "C:\\ProgramData\\checkmk\\agent\\config".into(),
        Err(VarError::NotUnicode(path)) => return Err(format!("Path {path:?} is not utf-8.")),
    };
    Ok(Utf8PathBuf::from(config_dir).join("robotmk.json"))
}

/// Replaces the secrets of the configuration, which Checkmk does not need, so they do not end up
/// in the agent output.
fn redact_secrets(raw: &str) -> serde_json::Result<String> {
    const REDACTED: &str = "<redacted>";
    let mut config: Value = serde_json::from_str(raw)?;
    for plan in config
        .get_mut("plan_groups")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(|group| group.get_mut("plans").and_then(Value::as_array_mut))
        .flatten()
    {
        for variable in plan
            .pointer_mut("/robot_config/environment_variables_rendered_obfuscated")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(value) = variable.get_mut("value") {
                *value = REDACTED.into();
            }
        }
    }
    if let Some(password) = config.pointer_mut("/otlp_export/basic_auth/password") {
        *password = REDACTED.into();
    }
    serde_json::to_string(&config)
}

fn report_config_section(section: &ConfigSection) {
    let section_serialized =
        serde_json::to_string(section).expect("Unexpected serialization error: ConfigSection");
    println!("<<<robotmk_config_v2:sep(0)>>>");
    println!("{section_serialized}");
}

fn print_sections(sections: &[Section], stdout: &mut impl io::Write) {
    // TODO: Test this function.
    for section in sections.iter() {
        let mut with_header = format!("<<<{}:sep(0)>>>\n{}\n", section.name, section.content);
        if let Host::Piggyback(host) = &section.host {
            with_header = format!("<<<<{host}>>>>\n{with_header}<<<<>>>>\n");
        }
        write!(stdout, "{with_header}").unwrap();
    }
}

fn main() {
    let arguments = Args::parse();
    let config_path = match determine_config_path(arguments.config_path) {
        Ok(p) => p,
        Err(e) => {
            report_config_section(&ConfigSection::ReadingError(e));
            return;
        }
    };
    let raw = match read_to_string(&config_path) {
        Ok(raw) => raw,
        Err(e) => {
            let message = format!("Error while reading {config_path}: {e}");
            report_config_section(&ConfigSection::ReadingError(message));
            return;
        }
    };
    let config: Config = match serde_json::from_str(&raw) {
        Ok(config) => config,
        Err(e) => {
            let message = format!("Error while reading {config_path}: {e}");
            report_config_section(&ConfigSection::ReadingError(message));
            return;
        }
    };
    report_config_section(&ConfigSection::FileContent(
        redact_secrets(&raw).expect("Unexpected error: configuration parsed before"),
    ));
    let sections = read(
        results_directory(&config.runtime_directory),
        &Locker::new(&config_path, None),
    )
    .unwrap();
    print_sections(&sections, &mut io::stdout());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redact_secrets_replaces_secret_environment_variables_and_password() {
        let raw = json!({
            "plan_groups": [{"plans": [{"robot_config": {
                "environment_variables_rendered_obfuscated": [{"name": "PASSWORD", "value": "s3cret"}]
            }}]}],
            "otlp_export": {"host": "checkmk", "basic_auth": {"username": "robotmk", "password": "s3cret"}}
        })
        .to_string();

        let redacted: Value = serde_json::from_str(&redact_secrets(&raw).unwrap()).unwrap();

        assert_eq!(
            redacted,
            json!({
                "plan_groups": [{"plans": [{"robot_config": {
                    "environment_variables_rendered_obfuscated": [{"name": "PASSWORD", "value": "<redacted>"}]
                }}]}],
                "otlp_export": {"host": "checkmk", "basic_auth": {"username": "robotmk", "password": "<redacted>"}}
            })
        );
    }

    #[test]
    fn redact_secrets_keeps_configuration_without_secrets() {
        let raw = r#"{"runtime_directory":"/runtime","plan_groups":[],"otlp_export":null}"#;

        assert_eq!(redact_secrets(raw).unwrap(), raw);
    }
}
