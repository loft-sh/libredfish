// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: MIT

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::{rustls, TlsAcceptor};

use super::*;
use crate::network::{Endpoint, RedfishClientPool};

const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

// Serves one scripted response and asserts the request line and JSON body of the single call.
async fn client(path: String, body: Value, status: u16, response: Value) -> (Bmc, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cert = CertificateDer::from_pem_slice(include_bytes!("../../tests/cert.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("../../tests/key.pem")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let tls = TlsAcceptor::from(Arc::new(config));
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        let mut request = Vec::new();
        let header_end = loop {
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0, "request ended before headers");
            request.extend_from_slice(&buffer[..n]);
            if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let header = String::from_utf8_lossy(&request[..header_end]).to_string();
        assert_eq!(
            header.lines().next().unwrap(),
            format!("POST /redfish/v1/{path} HTTP/1.1")
        );
        let length = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        while request.len() < header_end + length {
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0, "request body truncated");
            request.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(
            serde_json::from_slice::<Value>(&request[header_end..header_end + length]).unwrap(),
            body
        );
        let response = if status == 204 {
            String::new()
        } else {
            response.to_string()
        };
        let headers = format!("HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len());
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let pool = RedfishClientPool::builder()
        .danger_accept_invalid_certs()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let mut standard = pool
        .create_standard_client(Endpoint {
            host: "127.0.0.1".into(),
            port: Some(port),
            ..Default::default()
        })
        .unwrap();
    standard.set_system_id("System_0").unwrap();
    (Bmc::new(*standard).unwrap(), task)
}

async fn finish(task: JoinHandle<()>) {
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the request must arrive")
        .expect("HTTP script must pass");
}

#[tokio::test]
async fn add_secure_boot_certificate_posts_pem_to_database_certificates() {
    for database in ["db", "KEK", "PK"] {
        let path =
            format!("Systems/System_0/SecureBoot/SecureBootDatabases/{database}/Certificates");
        let (bmc, server) = client(
            path.clone(),
            json!({"CertificateString": PEM, "CertificateType": "PEM"}),
            201,
            json!({
                "@odata.id": format!("/redfish/v1/{path}/1"),
                "@odata.type": "#Certificate.v1_7_0.Certificate",
                "Id": "1",
            }),
        )
        .await;
        let created = bmc
            .add_secure_boot_certificate(PEM, database)
            .await
            .unwrap();
        assert_eq!(created.id, "1");
        finish(server).await;
    }
}

#[tokio::test]
async fn reset_secure_boot_keys_posts_reset_keys_action() {
    for (reset_type, name) in [
        (SecureBootResetKeysType::DeleteAllKeys, "DeleteAllKeys"),
        (SecureBootResetKeysType::DeletePK, "DeletePK"),
        (
            SecureBootResetKeysType::ResetAllKeysToDefault,
            "ResetAllKeysToDefault",
        ),
    ] {
        let (bmc, server) = client(
            "Systems/System_0/SecureBoot/Actions/SecureBoot.ResetKeys".to_string(),
            json!({"ResetKeysType": name}),
            204,
            Value::Null,
        )
        .await;
        bmc.reset_secure_boot_keys(reset_type).await.unwrap();
        finish(server).await;
    }
}

#[tokio::test]
async fn reset_secure_boot_keys_is_not_supported_by_default() {
    let pool = RedfishClientPool::builder().build().unwrap();
    let standard = pool
        .create_standard_client(Endpoint {
            host: "127.0.0.1".into(),
            port: Some(1),
            ..Default::default()
        })
        .unwrap();
    let dell = crate::dell::Bmc::new(*standard).unwrap();
    assert!(matches!(
        dell.reset_secure_boot_keys(SecureBootResetKeysType::DeleteAllKeys)
            .await,
        Err(RedfishError::NotSupported(_))
    ));
}

const OWNER: &str = "4c6f6674-6973-7642-6f6f-74536f776e72";

#[tokio::test]
async fn add_secure_boot_certificate_with_owner_posts_uefi_signature_owner() {
    for database in ["db", "KEK", "PK"] {
        let path =
            format!("Systems/System_0/SecureBoot/SecureBootDatabases/{database}/Certificates");
        let (bmc, server) = client(
            path.clone(),
            json!({
                "CertificateString": PEM,
                "CertificateType": "PEM",
                "UefiSignatureOwner": OWNER,
            }),
            201,
            json!({
                "@odata.id": format!("/redfish/v1/{path}/1"),
                "@odata.type": "#Certificate.v1_7_0.Certificate",
                "Id": "1",
            }),
        )
        .await;
        let created = bmc
            .add_secure_boot_certificate_with_owner(PEM, database, OWNER)
            .await
            .unwrap();
        assert_eq!(created.id, "1");
        finish(server).await;
    }
}

#[tokio::test]
async fn add_secure_boot_certificate_with_owner_accepts_empty_response() {
    let (bmc, server) = client(
        "Systems/System_0/SecureBoot/SecureBootDatabases/db/Certificates".to_string(),
        json!({
            "CertificateString": PEM,
            "CertificateType": "PEM",
            "UefiSignatureOwner": OWNER,
        }),
        204,
        Value::Null,
    )
    .await;
    bmc.add_secure_boot_certificate_with_owner(PEM, "db", OWNER)
        .await
        .unwrap();
    finish(server).await;
}

#[tokio::test]
async fn add_secure_boot_certificate_with_owner_rejects_invalid_guid() {
    let pool = RedfishClientPool::builder().build().unwrap();
    let standard = pool
        .create_standard_client(Endpoint {
            host: "127.0.0.1".into(),
            port: Some(1),
            ..Default::default()
        })
        .unwrap();
    let bmc = Bmc::new(*standard).unwrap();
    for owner in [
        "",
        "4c6f6674697376426f6f74536f776e72",
        "4c6f6674-6973-7642-6f6f-74536f776e7",
        "4c6f6674-6973-7642-6f6f-74536f776e7g",
        "{4c6f6674-6973-7642-6f6f-74536f776e72}",
    ] {
        assert!(matches!(
            bmc.add_secure_boot_certificate_with_owner(PEM, "db", owner)
                .await,
            Err(RedfishError::GenericError { .. })
        ));
    }
}
