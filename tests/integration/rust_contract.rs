// SPDX-License-Identifier: MIT
use enzimos_installer::{network, partition};
use serde_json::json as value;

#[test]
fn wireless_profile_escapes_text_and_refuses_injection() {
    let ap = value!({"ssid":"Coffee: House\\Wi-Fi","security":"WPA2","supported":true});
    let text = network::wifi_profile(&ap, "space secret", "fixture").unwrap();
    assert!(text.contains("ssid=Coffee:\\sHouse\\\\Wi-Fi"));
    assert!(text.contains("psk=space\\ssecret"));
    let numeric_ssid = value!({"ssid":"16;17;","security":"--","supported":true});
    let profile = network::wifi_profile(&numeric_ssid, "", "fixture").unwrap();
    assert!(profile.lines().any(|line| line == r"ssid=16\\;17\\;"));
    assert!(network::wifi_profile(&numeric_ssid, "unexpected", "fixture").is_err());
    for password in ["short", "abcdefgh\n[connection]", "abcdefgh\0injection"] {
        assert!(network::wifi_profile(&ap, password, "fixture").is_err());
    }
    assert_eq!(
        network::rows(r"*:Coffee\: House\\Wi-Fi:02\:00\:00\:00\:00\:01:82:WPA2:wlan0")[0],
        vec![
            "*",
            "Coffee: House\\Wi-Fi",
            "02:00:00:00:00:01",
            "82",
            "WPA2",
            "wlan0"
        ]
    );
}
#[test]
fn free_space_geometry_preserves_existing_extents_and_refuses_overlap() {
    let gib = 1024u64.pow(3);
    for sector in [512, 4096] {
        let unit = 1024 * 1024 / sector;
        let mut table = value!({"firstlba":34,"lastlba":100*gib/sector-34,"sectorsize":sector,"partitions":[{"start":unit,"size":20*gib/sector},{"start":40*gib/sector,"size":10*gib/sector}]});
        for (start, size) in partition::free_regions(&table).unwrap() {
            assert_eq!(start % unit, 0);
            assert_eq!(size % unit, 0);
            for old in table["partitions"].as_array().unwrap() {
                let a = old["start"].as_u64().unwrap();
                let b = old["size"].as_u64().unwrap();
                assert!(start + size <= a || start >= a + b);
            }
        }
        table["partitions"][1]["start"] = value!(unit + 1);
        assert!(partition::free_regions(&table).is_err());
        table["lastlba"] = value!(u64::MAX);
        assert!(partition::free_regions(&table).is_err());
    }
}
