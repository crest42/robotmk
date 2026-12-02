//! The export of test results to the data backend.
//!
//! The listener of the Robotmk library in the robot run exports the results. It reads the
//! connection from the standard OpenTelemetry exporter variables, which are set here.
use crate::command_spec::CommandSpec;
use crate::config::{OtlpExportConfig, OtlpExportProtocol};
use crate::plans::percent_encode;

use anyhow::{Context, Result as AnyhowResult, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use camino::{Utf8Path, Utf8PathBuf};
use std::fs::write;
use std::net::Ipv6Addr;

/// The listener of the Robotmk library, which the user installs into the environment of the plan.
pub const LISTENER: &str = "RobotmkLibrary.instrumentation.listener.RobotmkListener";

const PROTOCOL_ENV: &str = "OTEL_EXPORTER_OTLP_PROTOCOL";
const ENDPOINT_ENV: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
const CERTIFICATE_ENV: &str = "OTEL_EXPORTER_OTLP_CERTIFICATE";
const HEADERS_ENV: &str = "OTEL_EXPORTER_OTLP_HEADERS";
/// The exporter variables the SDK reads, generic and per signal. The signal-specific ones take
/// precedence, so all of them are cleared before the export sets its own.
const EXPORTER_VARIABLES: [&str; 15] = [
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_INSECURE",
    "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_INSECURE",
    "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_INSECURE",
];
const CA_CERTIFICATE_FILE_NAME: &str = "otlp_export_ca.pem";

#[derive(Clone, Debug, PartialEq)]
pub struct OtlpExport {
    protocol: &'static str,
    endpoint: String,
    ca_certificate_path: Option<Utf8PathBuf>,
    headers: Option<String>,
}

impl OtlpExport {
    /// Writes the CA certificate, if any, into the directory, which must be readable by the
    /// session running the robot.
    pub fn prepare(config: &OtlpExportConfig, directory: &Utf8Path) -> AnyhowResult<Self> {
        let host = url_host(&config.host)?;
        let ca_certificate_path = match config
            .tls
            .as_ref()
            .and_then(|tls| tls.ca_certificate.as_ref())
        {
            Some(ca_certificate) => {
                let path = directory.join(CA_CERTIFICATE_FILE_NAME);
                write(&path, ca_certificate)
                    .context(format!("Failed to write CA certificate to {path}"))?;
                Some(path)
            }
            None => None,
        };
        Ok(Self {
            protocol: match config.protocol {
                OtlpExportProtocol::Http => "http/protobuf",
                OtlpExportProtocol::Grpc => "grpc",
            },
            endpoint: format!(
                "{scheme}://{host}:{port}",
                scheme = if config.tls.is_some() {
                    "https"
                } else {
                    "http"
                },
                port = config.port,
            ),
            ca_certificate_path,
            headers: config.basic_auth.as_ref().map(|basic_auth| {
                let credentials =
                    STANDARD.encode(format!("{}:{}", basic_auth.username, basic_auth.password));
                format!(
                    "Authorization={}",
                    percent_encode(&format!("Basic {credentials}"))
                )
            }),
        })
    }

    /// Sets the exporter variables, replacing exporter variables configured for the plan or
    /// inherited from the scheduler.
    pub fn set_variables(&self, command_spec: &mut CommandSpec) {
        for variable in EXPORTER_VARIABLES {
            command_spec.clear_env(variable);
        }
        command_spec
            .add_plain_env(PROTOCOL_ENV, self.protocol)
            .add_plain_env(ENDPOINT_ENV, &self.endpoint);
        if let Some(ca_certificate_path) = &self.ca_certificate_path {
            command_spec.add_plain_env(CERTIFICATE_ENV, ca_certificate_path.as_str());
        }
        if let Some(headers) = &self.headers {
            command_spec.add_obfuscated_env(HEADERS_ENV, headers);
        }
    }
}

/// The host as part of a URL: an IPv6 address in brackets, with its zone ID percent-encoded.
fn url_host(host: &str) -> AnyhowResult<String> {
    if host.contains(':') {
        let (address, zone) = match host.split_once('%') {
            Some((address, zone)) => (address, Some(zone)),
            None => (host, None),
        };
        if address.parse::<Ipv6Addr>().is_err()
            || zone.is_some_and(|zone| {
                zone.is_empty() || !zone.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
            })
        {
            bail!("Invalid OTLP receiver host {host}");
        }
        return Ok(match zone {
            Some(zone) => format!("[{address}%25{zone}]"),
            None => format!("[{address}]"),
        });
    }
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("Invalid OTLP receiver host {host}");
    }
    Ok(host.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{OtlpExportBasicAuth, OtlpExportTls};
    use std::fs::read_to_string;

    fn config() -> OtlpExportConfig {
        OtlpExportConfig {
            protocol: OtlpExportProtocol::Http,
            host: "checkmk.example.com".into(),
            port: 4318,
            tls: None,
            basic_auth: None,
        }
    }

    fn variables(config: &OtlpExportConfig, directory: &Utf8Path) -> CommandSpec {
        let mut command_spec = CommandSpec::new("python");
        OtlpExport::prepare(config, directory)
            .unwrap()
            .set_variables(&mut command_spec);
        command_spec
    }

    fn temp_dir() -> (tempfile::TempDir, Utf8PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        (dir, path)
    }

    #[test]
    fn plain_connection_exports_over_http() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(&config(), &path);

        assert_eq!(
            command_spec.envs_rendered_plain,
            [
                (PROTOCOL_ENV.into(), "http/protobuf".into()),
                (
                    ENDPOINT_ENV.into(),
                    "http://checkmk.example.com:4318".into()
                ),
            ]
        );
        assert!(command_spec.envs_rendered_obfuscated.is_empty());
    }

    #[test]
    fn grpc_sets_the_grpc_protocol() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(
            &OtlpExportConfig {
                protocol: OtlpExportProtocol::Grpc,
                port: 4317,
                ..config()
            },
            &path,
        );

        assert_eq!(
            command_spec.envs_rendered_plain,
            [
                (PROTOCOL_ENV.into(), "grpc".into()),
                (
                    ENDPOINT_ENV.into(),
                    "http://checkmk.example.com:4317".into()
                ),
            ]
        );
    }

    #[test]
    fn ipv6_host_is_bracketed() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(
            &OtlpExportConfig {
                host: "fd00::1".into(),
                ..config()
            },
            &path,
        );

        assert_eq!(
            command_spec.envs_rendered_plain,
            [
                (PROTOCOL_ENV.into(), "http/protobuf".into()),
                (ENDPOINT_ENV.into(), "http://[fd00::1]:4318".into()),
            ]
        );
    }

    #[test]
    fn tls_exports_over_https_with_the_custom_ca_certificate() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(
            &OtlpExportConfig {
                tls: Some(OtlpExportTls {
                    ca_certificate: Some("-----BEGIN CERTIFICATE-----".into()),
                }),
                ..config()
            },
            &path,
        );

        assert_eq!(
            command_spec.envs_rendered_plain,
            [
                (PROTOCOL_ENV.into(), "http/protobuf".into()),
                (
                    ENDPOINT_ENV.into(),
                    "https://checkmk.example.com:4318".into()
                ),
                (
                    CERTIFICATE_ENV.into(),
                    path.join(CA_CERTIFICATE_FILE_NAME).to_string()
                ),
            ]
        );
    }

    #[test]
    fn tls_writes_the_custom_ca_certificate() {
        let (_dir, path) = temp_dir();

        OtlpExport::prepare(
            &OtlpExportConfig {
                tls: Some(OtlpExportTls {
                    ca_certificate: Some("-----BEGIN CERTIFICATE-----".into()),
                }),
                ..config()
            },
            &path,
        )
        .unwrap();

        assert_eq!(
            read_to_string(path.join(CA_CERTIFICATE_FILE_NAME)).unwrap(),
            "-----BEGIN CERTIFICATE-----"
        );
    }

    #[test]
    fn tls_without_custom_ca_exports_over_https_without_certificate() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(
            &OtlpExportConfig {
                tls: Some(OtlpExportTls {
                    ca_certificate: None,
                }),
                ..config()
            },
            &path,
        );

        assert_eq!(
            command_spec.envs_rendered_plain,
            [
                (PROTOCOL_ENV.into(), "http/protobuf".into()),
                (
                    ENDPOINT_ENV.into(),
                    "https://checkmk.example.com:4318".into()
                ),
            ]
        );
        assert!(!path.join(CA_CERTIFICATE_FILE_NAME).exists());
    }

    #[test]
    fn basic_auth_is_an_obfuscated_percent_encoded_header() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(
            &OtlpExportConfig {
                basic_auth: Some(OtlpExportBasicAuth {
                    username: "robotmk".into(),
                    password: "secret".into(),
                }),
                ..config()
            },
            &path,
        );

        // base64("robotmk:secret") = "cm9ib3RtazpzZWNyZXQ="
        assert_eq!(
            command_spec.envs_rendered_obfuscated,
            [(
                HEADERS_ENV.into(),
                "Authorization=Basic%20cm9ib3RtazpzZWNyZXQ%3D".into()
            )]
        );
    }

    #[test]
    fn signal_specific_variables_configured_for_the_plan_are_removed() {
        let (_dir, path) = temp_dir();
        let mut command_spec = CommandSpec::new("python");
        command_spec.add_plain_env(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://elsewhere:4318",
        );

        OtlpExport::prepare(&config(), &path)
            .unwrap()
            .set_variables(&mut command_spec);

        assert!(
            !command_spec
                .envs_rendered_plain
                .iter()
                .any(|(key, _)| key == "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        );
    }

    #[test]
    fn exporter_variables_inherited_from_the_scheduler_are_removed() {
        let (_dir, path) = temp_dir();
        let mut command_spec = CommandSpec::new("python");

        OtlpExport::prepare(&config(), &path)
            .unwrap()
            .set_variables(&mut command_spec);

        assert_eq!(command_spec.envs_removed, EXPORTER_VARIABLES);
    }

    #[test]
    fn ipv6_host_with_zone_id_is_bracketed_and_encoded() {
        let (_dir, path) = temp_dir();

        let command_spec = variables(
            &OtlpExportConfig {
                host: "fe80::1%eth0".into(),
                ..config()
            },
            &path,
        );

        assert!(
            command_spec
                .envs_rendered_plain
                .contains(&(ENDPOINT_ENV.into(), "http://[fe80::1%25eth0]:4318".into()))
        );
    }

    #[test]
    fn invalid_host_is_rejected() {
        let (_dir, path) = temp_dir();

        let result = OtlpExport::prepare(
            &OtlpExportConfig {
                host: "user@checkmk.example.com/path".into(),
                ..config()
            },
            &path,
        );

        assert!(result.is_err());
    }

    #[test]
    fn variables_configured_for_the_plan_are_replaced() {
        let (_dir, path) = temp_dir();
        let mut command_spec = CommandSpec::new("python");
        command_spec
            .add_obfuscated_env(ENDPOINT_ENV, "http://elsewhere:4318")
            .add_obfuscated_env("OTHER", "value");

        OtlpExport::prepare(&config(), &path)
            .unwrap()
            .set_variables(&mut command_spec);

        assert_eq!(
            command_spec.envs_rendered_obfuscated,
            [("OTHER".into(), "value".into())]
        );
        assert_eq!(
            command_spec.envs_rendered_plain,
            [
                (PROTOCOL_ENV.into(), "http/protobuf".into()),
                (
                    ENDPOINT_ENV.into(),
                    "http://checkmk.example.com:4318".into()
                ),
            ]
        );
    }
}
