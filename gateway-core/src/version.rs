use crate::pb::{ComponentInfo, ProtocolVersion};
use serde::Serialize;

pub const COMPONENT_NAME: &str = "SessionLayer Gateway";

pub const SEMVER: &str = env!("CARGO_PKG_VERSION");

/// The CP gRPC range this Gateway speaks. 1.1 is the baseline of the GA line: 1.0 was the
/// pre-mTLS surface, so a 1.0 peer holds no client certificate and could call nothing after
/// negotiating. From 1.2 on, `PROTOCOL_MIN` is `max(1.1, PROTOCOL_MAX - 1 minor)`
/// (`contracts/VERSIONING.md` §4).
pub const PROTOCOL_MIN: (u32, u32) = (1, 1);

pub const PROTOCOL_MAX: (u32, u32) = (1, 1);

pub fn protocol_version((major, minor): (u32, u32)) -> ProtocolVersion {
    ProtocolVersion { major, minor }
}

pub fn format_version(v: &ProtocolVersion) -> String {
    format!("{}.{}", v.major, v.minor)
}

pub fn protocol_range() -> String {
    format!(
        "{}.{}-{}.{}",
        PROTOCOL_MIN.0, PROTOCOL_MIN.1, PROTOCOL_MAX.0, PROTOCOL_MAX.1
    )
}

pub fn component_info() -> ComponentInfo {
    ComponentInfo {
        name: COMPONENT_NAME.to_string(),
        semver: SEMVER.to_string(),
        protocol_min: Some(protocol_version(PROTOCOL_MIN)),
        protocol_max: Some(protocol_version(PROTOCOL_MAX)),
    }
}

/// The descriptor `--version-json` prints. Its shape is the Control Plane's
/// `GET /v1/version` body (`VersionInfo` in the OpenAPI contract), so one parser
/// reads the version of every component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionInfo {
    pub component: &'static str,
    pub version: &'static str,
    pub protocols: ProtocolRanges,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolRanges {
    pub control_plane_gateway_grpc: ProtocolRange,
    pub agent_gateway_wire: ProtocolRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtocolRange {
    pub min: String,
    pub max: String,
}

impl ProtocolRange {
    fn of(min: (u32, u32), max: (u32, u32)) -> Self {
        Self {
            min: format_version(&protocol_version(min)),
            max: format_version(&protocol_version(max)),
        }
    }
}

pub fn version_info() -> VersionInfo {
    VersionInfo {
        component: COMPONENT_NAME,
        version: SEMVER,
        protocols: ProtocolRanges {
            control_plane_gateway_grpc: ProtocolRange::of(PROTOCOL_MIN, PROTOCOL_MAX),
            agent_gateway_wire: ProtocolRange::of(
                crate::agent::WIRE_PROTOCOL_MIN,
                crate::agent::WIRE_PROTOCOL_MAX,
            ),
        },
    }
}

/// The highest version both ranges contain (`contracts/VERSIONING.md` §3), shared by the gRPC
/// and wire negotiations. A range that spans majors or is inverted shares no version with
/// anything, and neither does an unset one: its bounds read as 0.0, which no release supports.
pub fn resolve_common_version(
    a_min: (u32, u32),
    a_max: (u32, u32),
    b_min: (u32, u32),
    b_max: (u32, u32),
) -> Option<(u32, u32)> {
    let valid = |min: (u32, u32), max: (u32, u32)| min.0 == max.0 && min <= max;
    if !valid(a_min, a_max) || !valid(b_min, b_max) {
        return None;
    }
    let lower = a_min.max(b_min);
    let upper = a_max.min(b_max);
    (lower <= upper).then_some(upper)
}

/// The bounds a `ComponentInfo` advertises, with an unset bound read as 0.0.
pub fn advertised_range(info: &ComponentInfo) -> ((u32, u32), (u32, u32)) {
    let bound = |v: &Option<ProtocolVersion>| v.as_ref().map_or((0, 0), |v| (v.major, v.minor));
    (bound(&info.protocol_min), bound(&info.protocol_max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_component_info_advertises_the_1_1_baseline() {
        let info = component_info();
        assert_eq!(info.name, "SessionLayer Gateway");
        assert_eq!(
            info.protocol_min,
            Some(ProtocolVersion { major: 1, minor: 1 })
        );
        assert_eq!(
            info.protocol_max,
            Some(ProtocolVersion { major: 1, minor: 1 })
        );
    }

    #[test]
    fn protocol_range_renders_1_1_to_1_1() {
        assert_eq!(protocol_range(), "1.1-1.1");
    }

    #[test]
    fn version_info_has_the_v1_version_shape() {
        let json = serde_json::to_value(version_info()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "component": "SessionLayer Gateway",
                "version": env!("CARGO_PKG_VERSION"),
                "protocols": {
                    "controlPlaneGatewayGrpc": { "min": "1.1", "max": "1.1" },
                    "agentGatewayWire": { "min": "1.0", "max": "1.0" }
                }
            })
        );
    }

    #[test]
    fn resolves_identical_ranges() {
        assert_eq!(
            resolve_common_version((1, 0), (1, 0), (1, 0), (1, 0)),
            Some((1, 0))
        );
    }

    #[test]
    fn resolves_to_highest_common_minor() {
        assert_eq!(
            resolve_common_version((1, 0), (1, 0), (1, 0), (1, 2)),
            Some((1, 0))
        );
        assert_eq!(
            resolve_common_version((1, 0), (1, 2), (1, 0), (1, 0)),
            Some((1, 0))
        );
        assert_eq!(
            resolve_common_version((1, 0), (1, 3), (1, 1), (1, 3)),
            Some((1, 3))
        );
    }

    #[test]
    fn n_minus_one_window_overlaps() {
        assert_eq!(
            resolve_common_version((1, 0), (1, 1), (1, 0), (1, 0)),
            Some((1, 0))
        );
    }

    #[test]
    fn disjoint_major_has_no_common_version() {
        assert_eq!(resolve_common_version((1, 0), (1, 0), (2, 0), (2, 0)), None);
        assert_eq!(resolve_common_version((2, 0), (2, 5), (1, 0), (1, 9)), None);
    }

    #[test]
    fn invalid_ranges_have_no_common_version() {
        // Spans majors, inverted, and unset (0.0): none resolves, in either position.
        for (min, max) in [((1, 1), (2, 0)), ((1, 2), (1, 1)), ((0, 0), (0, 0))] {
            assert_eq!(resolve_common_version(min, max, (1, 0), (1, 9)), None);
            assert_eq!(resolve_common_version((1, 0), (1, 9), min, max), None);
        }
    }

    #[test]
    fn an_unset_range_reads_as_0_0() {
        assert_eq!(
            advertised_range(&ComponentInfo::default()),
            ((0, 0), (0, 0))
        );
        assert_eq!(
            advertised_range(&component_info()),
            (PROTOCOL_MIN, PROTOCOL_MAX)
        );
    }
}
