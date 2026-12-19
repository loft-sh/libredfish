/*
 * SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: MIT
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::model::ODataId;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct ComponentIntegrities {
    pub members: Vec<ComponentIntegrity>,
    pub name: String,
    #[serde(rename = "Members@odata.count")]
    pub count: i16,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct ComponentIntegrity {
    // Dell GB300 BMCs omit it on the TPM member.
    #[serde(default)]
    pub component_integrity_enabled: bool,
    pub component_integrity_type: String,
    pub component_integrity_type_version: String,
    pub id: String,
    pub name: String,
    pub target_component_uri: Option<String>,
    #[serde(rename = "SPDM")]
    pub spdm: Option<SPDMData>,
    pub actions: Option<SPDMActions>,
    pub links: Option<ComponentsProtectedLinks>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct ComponentsProtectedLinks {
    pub components_protected: Vec<ODataId>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct SPDMData {
    pub identity_authentication: IdentityAuthentication,
    pub requester: ODataId,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct IdentityAuthentication {
    pub responder_authentication: ResponderAuthentication,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct ResponderAuthentication {
    /// Absent on BMCs that report an SPDM responder without publishing its
    /// identity certificate. Optional in the Redfish schema.
    pub component_certificate: Option<ODataId>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct SPDMActions {
    #[serde(rename = "#ComponentIntegrity.SPDMGetSignedMeasurements")]
    pub get_signed_measurements: Option<SPDMGetSignedMeasurements>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SPDMGetSignedMeasurements {
    /// Optional Redfish annotation; BMCs may expose the action without
    /// describing its parameters.
    #[serde(rename = "@Redfish.ActionInfo")]
    pub action_info: Option<String>,
    pub target: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct CaCertificate {
    pub certificate_string: String,
    pub certificate_type: String,
    pub certificate_usage_types: Vec<String>,
    pub id: String,
    pub name: String,
    #[serde(rename = "SPDM")]
    pub spdm: SlotInfo,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct SlotInfo {
    pub slot_id: u16,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct Evidence {
    pub hashing_algorithm: String,
    pub signed_measurements: String,
    pub signing_algorithm: String,
    pub version: String,
}

pub struct RegexToFirmwareIdOptions {
    pub pattern: Regex,
    pub id_prefix: &'static str,
    // if suffix is needed, add another member `id_suffix` here.
}

/// Members of a ComponentIntegrity collection that came back as bare links,
/// with their path below /redfish/v1/. Some BMCs ignore $expand.
pub fn unexpanded_members(collection: &serde_json::Value) -> Vec<(usize, String)> {
    let Some(members) = collection
        .get("Members")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    members
        .iter()
        .enumerate()
        .filter(|(_, member)| member.get("ComponentIntegrityType").is_none())
        .filter_map(|(index, member)| {
            let id = member.get("@odata.id")?.as_str()?;
            Some((index, id.replacen("/redfish/v1/", "", 1)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::model::component_integrity::{
        unexpanded_members, CaCertificate, ComponentIntegrities, ComponentIntegrity,
    };

    /// TPM_0 of a Dell GB300 tray BMC (172.16.2.65, 2026-12-19), PCR values cut to two.
    const DELL_GB300_TPM_0: &str = r##"{
    "@odata.context": "/redfish/v1/$metadata#ComponentIntegrity.ComponentIntegrity",
    "@odata.id": "/redfish/v1/ComponentIntegrity/TPM_0",
    "@odata.type": "#ComponentIntegrity.v1_3_0.ComponentIntegrity",
    "ComponentIntegrityType": "TPM",
    "ComponentIntegrityTypeVersion": "2.0",
    "Id": "TPM_0",
    "Name": "ComponentIntegrity_TPM_0",
    "TPM": {
        "MeasurementSet": {
            "Measurements": [
                {"Measurement": "G3UOASlQjvp9jy97QaRYORo1aS34auPaXlUJTWXgSh6kUhdfVT4Ojzh8cJTkthLt", "MeasurementHashAlgorithm": "TPM_ALG_SHA384", "PCR": 0},
                {"Measurement": "mEQcf3Yl0QBYxHaDrsSGzjEcYzI161VVk6fueREh41eK5y0E7O9mHyctWQWLd681", "MeasurementHashAlgorithm": "TPM_ALG_SHA384", "PCR": 7}
            ]
        }
    },
    "TargetComponentURI": "/redfish/v1/Chassis/Chassis_0/TrustedComponents/TPM_0"
}"##;

    /// HGX_IRoT_GPU_0 of the same BMC.
    const DELL_GB300_IROT_GPU_0: &str = r##"{
    "@odata.id": "/redfish/v1/ComponentIntegrity/HGX_IRoT_GPU_0",
    "@odata.type": "#ComponentIntegrity.v1_0_0.ComponentIntegrity",
    "Actions": {
        "#ComponentIntegrity.SPDMGetSignedMeasurements": {
            "@Redfish.ActionInfo": "/redfish/v1/ComponentIntegrity/HGX_IRoT_GPU_0/SPDMGetSignedMeasurementsActionInfo",
            "target": "/redfish/v1/ComponentIntegrity/HGX_IRoT_GPU_0/Actions/ComponentIntegrity.SPDMGetSignedMeasurements"
        }
    },
    "ComponentIntegrityEnabled": true,
    "ComponentIntegrityType": "SPDM",
    "ComponentIntegrityTypeVersion": "1.1.0",
    "Id": "HGX_IRoT_GPU_0",
    "Links": {
        "ComponentsProtected": [
            {"@odata.id": "/redfish/v1/Systems/HGX_Baseboard_0/Processors/GPU_0"}
        ]
    },
    "Name": "SPDM Integrity for HGX_IRoT_GPU_0",
    "SPDM": {
        "IdentityAuthentication": {
            "ResponderAuthentication": {
                "ComponentCertificate": {
                    "@odata.id": "/redfish/v1/Chassis/HGX_IRoT_GPU_0/Certificates/CertChain"
                }
            }
        },
        "Requester": {
            "@odata.id": "/redfish/v1/Managers/HGX_BMC_0"
        }
    },
    "TargetComponentURI": "/redfish/v1/Chassis/HGX_IRoT_GPU_0"
}"##;

    /// The collection that BMC returns for ComponentIntegrity?$expand=.($levels=1): links only.
    const DELL_GB300_EXPANDED: &str = r##"{
    "@odata.id": "/redfish/v1/ComponentIntegrity",
    "@odata.type": "#ComponentIntegrityCollection.ComponentIntegrityCollection",
    "Members": [
        {"@odata.context": "/redfish/v1/$metadatanil", "@odata.id": "/redfish/v1/ComponentIntegrity/HGX_IRoT_GPU_0"},
        {"@odata.context": "/redfish/v1/$metadatanil", "@odata.id": "/redfish/v1/ComponentIntegrity/TPM_0"}
    ],
    "Members@odata.count": 2,
    "Name": "ComponentIntegrity Collection"
}"##;

    #[test]
    fn test_dell_gb300_tpm_member_parses_as_not_enabled() {
        let parsed: ComponentIntegrity = serde_json::from_str(DELL_GB300_TPM_0).unwrap();
        assert!(!parsed.component_integrity_enabled);
        assert_eq!(parsed.component_integrity_type, "TPM");
        assert!(parsed.spdm.is_none());
    }

    #[test]
    fn test_dell_gb300_unexpanded_collection_is_completed_member_by_member() {
        let mut collection: serde_json::Value = serde_json::from_str(DELL_GB300_EXPANDED).unwrap();
        assert!(serde_json::from_value::<ComponentIntegrities>(collection.clone()).is_err());

        let stubs = unexpanded_members(&collection);
        assert_eq!(
            stubs,
            vec![
                (0, "ComponentIntegrity/HGX_IRoT_GPU_0".to_string()),
                (1, "ComponentIntegrity/TPM_0".to_string()),
            ]
        );

        let members = collection["Members"].as_array_mut().unwrap();
        members[0] = serde_json::from_str(DELL_GB300_IROT_GPU_0).unwrap();
        members[1] = serde_json::from_str(DELL_GB300_TPM_0).unwrap();
        assert!(unexpanded_members(&collection).is_empty());

        let parsed: ComponentIntegrities = serde_json::from_value(collection).unwrap();
        let spdm: Vec<_> = parsed
            .members
            .iter()
            .filter(|m| m.component_integrity_enabled && m.component_integrity_type == "SPDM")
            .map(|m| m.id.as_str())
            .collect();
        assert_eq!(spdm, vec!["HGX_IRoT_GPU_0"]);
    }

    /// An SPDM responder without a published identity certificate, and an
    /// action without its parameter annotation. Both properties are optional in
    /// the Redfish schema, and HPE iLO omits both.
    #[test]
    fn test_component_integrity_without_certificate_or_action_info() {
        let component_integrity = r##"{
    "@odata.id": "/redfish/v1/ComponentIntegrity/0",
    "@odata.type": "#ComponentIntegrity.v1_2_0.ComponentIntegrity",
    "Id": "0",
    "Actions": {
        "#ComponentIntegrity.SPDMGetSignedMeasurements": {
            "target": "/redfish/v1/ComponentIntegrity/0/Actions/ComponentIntegrity.SPDMGetSignedMeasurements"
        }
    },
    "ComponentIntegrityEnabled": false,
    "ComponentIntegrityType": "SPDM",
    "ComponentIntegrityTypeVersion": "N/A",
    "Name": "Component Integrity",
    "SPDM": {
        "IdentityAuthentication": {
            "ResponderAuthentication": {
                "VerificationStatus": null
            }
        },
        "Requester": {
            "@odata.id": "/redfish/v1/Managers/1"
        }
    },
    "TargetComponentURI": "/redfish/v1/Chassis/1/NetworkAdapters/00000000"
}"##;

        let parsed: ComponentIntegrity = serde_json::from_str(component_integrity).unwrap();
        let spdm = parsed.spdm.unwrap();
        assert!(spdm
            .identity_authentication
            .responder_authentication
            .component_certificate
            .is_none());

        // The action stays usable: only the annotation is missing.
        let action = parsed.actions.unwrap().get_signed_measurements.unwrap();
        assert!(action.action_info.is_none());
        assert_eq!(
            action.target,
            "/redfish/v1/ComponentIntegrity/0/Actions/ComponentIntegrity.SPDMGetSignedMeasurements"
        );
    }

    /// A responder that publishes both properties still parses them.
    #[test]
    fn test_component_integrity_with_certificate_and_action_info() {
        let component_integrity = r##"{
    "@odata.id": "/redfish/v1/ComponentIntegrity/ERoT_BMC_0",
    "Id": "ERoT_BMC_0",
    "Actions": {
        "#ComponentIntegrity.SPDMGetSignedMeasurements": {
            "@Redfish.ActionInfo": "/redfish/v1/ComponentIntegrity/ERoT_BMC_0/SPDMGetSignedMeasurementsActionInfo",
            "target": "/redfish/v1/ComponentIntegrity/ERoT_BMC_0/Actions/ComponentIntegrity.SPDMGetSignedMeasurements"
        }
    },
    "ComponentIntegrityEnabled": true,
    "ComponentIntegrityType": "SPDM",
    "ComponentIntegrityTypeVersion": "1.1.0",
    "Name": "ERoT_BMC_0 Integrity",
    "SPDM": {
        "IdentityAuthentication": {
            "ResponderAuthentication": {
                "ComponentCertificate": {
                    "@odata.id": "/redfish/v1/Chassis/ERoT_BMC_0/Certificates/CertChain"
                }
            }
        },
        "Requester": {
            "@odata.id": "/redfish/v1/Managers/BMC_0"
        }
    },
    "TargetComponentURI": "/redfish/v1/Managers/BMC_0"
}"##;

        let parsed: ComponentIntegrity = serde_json::from_str(component_integrity).unwrap();
        let certificate = parsed
            .spdm
            .unwrap()
            .identity_authentication
            .responder_authentication
            .component_certificate
            .unwrap();
        assert_eq!(
            certificate.odata_id,
            "/redfish/v1/Chassis/ERoT_BMC_0/Certificates/CertChain"
        );
        assert_eq!(
            parsed
                .actions
                .unwrap()
                .get_signed_measurements
                .unwrap()
                .action_info
                .unwrap(),
            "/redfish/v1/ComponentIntegrity/ERoT_BMC_0/SPDMGetSignedMeasurementsActionInfo"
        );
    }

    #[test]
    fn test_ca_certificate_serialization_deserialization() {
        let ca_certificate = r#"{
    "@odata.id": "/redfish/v1/Chassis/HGX_IRoT_GPU_0/Certificates/CertChain",
    "@odata.type": " #Certificate.v1_5_0.Certificate",
    "CertificateString": "-----BEGIN CERTIFICATE-----\nMIIDdDCCAvqgAwZ0UBCk+3B6JuSijznMdCaX+lwxJ0Eq7V\nSFpkQATVveySG/Qo8NreDDAfu5dAcVBr\n-----END CERTIFICATE-----\n",
    "CertificateType": "PEMchain",
    "CertificateUsageTypes": [
        "Device"
    ],
    "Id": "CertChain",
    "Name": "HGX_IRoT_GPU_0 Certificate Chain",
    "SPDM": {
        "SlotId": 0
    }
}"#;

        // test Deserialization
        let parsed_certificate: CaCertificate = serde_json::from_str(ca_certificate).unwrap();
        assert_eq!(parsed_certificate.id, "CertChain");
        assert_eq!(parsed_certificate.spdm.slot_id, 0);
        assert_eq!(parsed_certificate.certificate_usage_types.len(), 1);

        // test simple serialization
        serde_json::to_string(&parsed_certificate).unwrap();
    }
}
