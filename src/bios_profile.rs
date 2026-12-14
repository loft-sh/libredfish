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
use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::{
    model::service_root::RedfishVendor, model_coerce, supermicro::bios_attribute_name,
    BiosProfileType, BiosProfileVendor,
};

/// The site's BIOS values for a server model and the selected profile. A
/// server that reports no model gets none.
pub(crate) fn values_for_model(
    bios_profiles: &BiosProfileVendor,
    vendor: RedfishVendor,
    model: Option<&str>,
    selected_profile: BiosProfileType,
) -> HashMap<String, Value> {
    let Some(models) = bios_profiles.get(&vendor) else {
        return HashMap::new();
    };
    let Some(model) = model.filter(|model| !model.is_empty()) else {
        tracing::warn!("{vendor} server reports no model; skipping its BIOS profile");
        return HashMap::new();
    };
    models
        .get(&model_coerce(model))
        .and_then(|profiles| profiles.get(&selected_profile))
        .cloned()
        .unwrap_or_default()
}

/// The driver's BIOS values, each replaced by the site's value for the same
/// attribute. The setup check compares these.
pub(crate) fn expected_values(
    driver_values: Vec<(String, Value)>,
    site_values: &HashMap<String, Value>,
) -> Vec<(String, Value)> {
    driver_values
        .into_iter()
        .map(|(key, value)| {
            let value = site_value(site_values, &key).cloned().unwrap_or(value);
            (key, value)
        })
        .collect()
}

/// The BIOS values machine setup writes: the site's values for attributes this
/// BIOS has, and the `expected` ones. `expected` wins, so setup never writes a
/// value that its check rejects.
pub(crate) fn setup_values(
    current_attrs: &Map<String, Value>,
    expected: Vec<(String, Value)>,
    site_values: &HashMap<String, Value>,
) -> HashMap<String, Value> {
    for name in site_values.keys() {
        let exists = current_attrs
            .keys()
            .any(|key| key == name || bios_attribute_name(key) == name);
        if !exists {
            tracing::warn!("BIOS profile attribute {name} not found; skipping it");
        }
    }
    let mut values: HashMap<String, Value> = current_attrs
        .keys()
        .filter_map(|key| Some((key.clone(), site_value(site_values, key)?.clone())))
        .collect();
    for (key, value) in expected {
        if values.get(&key).is_some_and(|site| *site != value) {
            tracing::warn!(
                "BIOS profile attribute {key} keeps the driver's value; \
                 the client pool was built without this BIOS profile"
            );
        }
        values.insert(key, value);
    }
    values
}

/// The site's value for a BIOS attribute. The exact name wins over the name
/// without its hex suffix.
fn site_value<'a>(site_values: &'a HashMap<String, Value>, key: &str) -> Option<&'a Value> {
    site_values
        .get(key)
        .or_else(|| site_values.get(bios_attribute_name(key)))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{standard::RedfishStandard, Endpoint, RedfishClientPool};
    use serde_json::json;

    fn values(values: Value) -> HashMap<String, Value> {
        serde_json::from_value(values).unwrap()
    }

    fn performance_profile(
        vendor: RedfishVendor,
        model: &str,
        site_values: Value,
    ) -> BiosProfileVendor {
        HashMap::from([(
            vendor,
            HashMap::from([(
                model.to_string(),
                HashMap::from([(BiosProfileType::Performance, values(site_values))]),
            )]),
        )])
    }

    /// A client for a server of `model`, with the values its site sets. The
    /// site's profile is for `profile_model`.
    pub(crate) fn client_with_profile(
        vendor: RedfishVendor,
        model: Option<&str>,
        profile_model: &str,
        site_values: Value,
    ) -> (RedfishStandard, HashMap<String, Value>) {
        let pool = RedfishClientPool::builder().build().unwrap();
        let mut s = *pool.create_standard_client(Endpoint::default()).unwrap();
        s.vendor = Some(vendor);
        s.set_system_model(model.map(str::to_string));
        let bios_profiles = performance_profile(vendor, profile_model, site_values);
        let site_values = s.bios_profile_values(&bios_profiles, BiosProfileType::Performance);
        s.set_bios_profiles(Arc::new(bios_profiles), BiosProfileType::Performance);
        (s, site_values)
    }

    #[test]
    fn values_for_model_needs_a_matching_vendor_model_and_profile() {
        let bios_profiles = performance_profile(
            RedfishVendor::Supermicro,
            "SYS-821GE_TNHR",
            json!({"QuietBoot": true}),
        );
        for (case, vendor, model, selected_profile, expected) in [
            (
                "spaces in the model become underscores",
                RedfishVendor::Supermicro,
                Some("SYS-821GE TNHR"),
                BiosProfileType::Performance,
                values(json!({"QuietBoot": true})),
            ),
            (
                "another model",
                RedfishVendor::Supermicro,
                Some("SYS-221GE"),
                BiosProfileType::Performance,
                HashMap::new(),
            ),
            (
                "another profile",
                RedfishVendor::Supermicro,
                Some("SYS-821GE TNHR"),
                BiosProfileType::PowerEfficiency,
                HashMap::new(),
            ),
            (
                "another vendor",
                RedfishVendor::NvidiaGBx00,
                Some("SYS-821GE TNHR"),
                BiosProfileType::Performance,
                HashMap::new(),
            ),
            (
                "model could not be read",
                RedfishVendor::Supermicro,
                None,
                BiosProfileType::Performance,
                HashMap::new(),
            ),
            (
                "empty model",
                RedfishVendor::Supermicro,
                Some(""),
                BiosProfileType::Performance,
                HashMap::new(),
            ),
        ] {
            assert_eq!(
                values_for_model(&bios_profiles, vendor, model, selected_profile),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn setup_values_matches_suffixed_names_and_skips_unknown_ones() {
        let current_attrs = json!({
            "NUMA_003B": "Enabled",
            "TXTSupport_0062": "Disabled",
            "TXTSupport_0072": "Disabled",
            "TurboMode": "Enable",
        });
        let site_values = values(json!({
            "NUMA": "Disabled",
            "NotOnThisBios": "Enabled",
            "TXTSupport": "Enabled",
            "TXTSupport_0072": "Auto",
            "TurboMode": "Disable",
        }));

        assert_eq!(
            setup_values(current_attrs.as_object().unwrap(), vec![], &site_values),
            values(json!({
                "NUMA_003B": "Disabled",
                "TXTSupport_0062": "Enabled",
                "TXTSupport_0072": "Auto",
                "TurboMode": "Disable",
            }))
        );
    }
}
