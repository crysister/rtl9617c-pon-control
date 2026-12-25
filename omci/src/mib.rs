// SPDX-License-Identifier: GPL-2.0-only

use std::collections::{BTreeMap, BTreeSet};

use super::config::{fixed_width, IdentityConfig};
use super::protocol::{
    attribute_bit, Encoding, Request, Response, ACTION_CREATE, ACTION_DELETE, ACTION_GET,
    ACTION_GET_ALL_ALARMS, ACTION_GET_ALL_ALARMS_NEXT, ACTION_GET_CURRENT_DATA, ACTION_GET_NEXT,
    ACTION_MIB_RESET, ACTION_MIB_UPLOAD, ACTION_MIB_UPLOAD_NEXT, ACTION_SET, ACTION_SET_TABLE,
    ACTION_SYNCHRONIZE_TIME, ACTION_TEST, BASELINE_UPLOAD_VALUE_CAPACITY, RESULT_ATTRIBUTE_FAILED,
    RESULT_COMMAND_NOT_SUPPORTED, RESULT_INSTANCE_EXISTS, RESULT_PARAMETER_ERROR,
    RESULT_PROCESSING_ERROR, RESULT_SUCCESS, RESULT_UNKNOWN_INSTANCE, RESULT_UNKNOWN_ME,
};
use super::provisioning::{
    DataPathAttribute, DataPathCandidate, DataPathEntity, DataPathGraph, ProvisioningSnapshot,
    DATA_PATH_VLAN_ANY, DATA_PATH_VLAN_TAGGED, DATA_PATH_VLAN_UNTAGGED,
};
use super::schema::{self, AttributeAccess, AttributeKind, CreateSource, ManagedEntityOrigin};
use super::schema::*;
use super::security;

const TCONT_COUNT: u16 = 31;
const TCONT_FIRST_ENTITY: u16 = 0x8000;
const QUEUES_PER_TCONT: u16 = 8;
const UPSTREAM_PRIORITY_QUEUE_COUNT: u16 = TCONT_COUNT * QUEUES_PER_TCONT;
const TOTAL_GEM_PORT_COUNT: u16 = 248;
const VEIP_ENTITY: u16 = 0x0a01;
// G.988 9.1.2: advertise N:1, 1:M, 1:P, N:M, 1:MP, N:MP, and N:P connectivity modes.
const ONU2_G_CONNECTIVITY_CAPABILITY: u16 = 0x007f;
// Realtek OEM mib_EnhancedSecCtl.so generates 3 x 16 = 48 bytes in Attr 5.
const ENHANCED_SECURITY_ONU_CHALLENGE_ROWS: usize = 3;
// G.988 9.2.1: ANI-G defaults when DDM telemetry is not wired into OMCI.
const ANI_G_GEM_BLOCK_LENGTH: u16 = 48;
const ANI_G_OPTICAL_UNSUPPORTED: u16 = 0x8000;
const ANI_G_RESPONSE_TIME_NS: u16 = 35_000;
const ANI_G_TEST_SELF: u8 = 0x07;
const ANI_G_TEST_RESULT_LEN: usize = 15;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransceiverDiagnostics {
    pub temperature_raw: i16,
    pub voltage_raw: u16,
    pub bias_raw: u16,
    pub tx_power_raw: u16,
    pub rx_power_raw: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestResultNotification {
    pub encoding: Encoding,
    pub tci: u16,
    pub class_id: u16,
    pub entity_id: u16,
    pub payload: Vec<u8>,
}

fn optical_power_attr_dbm(raw_0p1_uw: u16) -> u16 {
    if raw_0p1_uw == 0 {
        return ANI_G_OPTICAL_UNSUPPORTED;
    }
    let dbm = 10.0 * (f64::from(raw_0p1_uw) / 10_000.0).log10();
    let scaled = (dbm * 500.0).round().clamp(-32_767.0, f64::from(i16::MAX)) as i16;
    scaled as u16
}

fn optical_power_test_dbu(raw_0p1_uw: u16) -> u16 {
    if raw_0p1_uw == 0 {
        return 0;
    }
    let dbm = 10.0 * (f64::from(raw_0p1_uw) / 10_000.0).log10();
    let scaled = ((dbm + 30.0) * 500.0)
        .round()
        .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
    scaled as u16
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttributeValueChange {
    pub class_id: u16,
    pub entity_id: u16,
    pub attribute_mask: u16,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Attribute {
    value: Vec<u8>,
    writable: bool,
    table_row_len: Option<usize>,
    table_rows: BTreeMap<Vec<u8>, Vec<u8>>,
    upload: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ManagedEntity {
    attributes: BTreeMap<u8, Attribute>,
}

impl ManagedEntity {
    fn read_only(mut self, index: u8, value: Vec<u8>) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value,
                writable: false,
                table_row_len: None,
                table_rows: BTreeMap::new(),
                upload: true,
            },
        );
        self
    }

    fn read_write(mut self, index: u8, value: Vec<u8>) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value,
                writable: true,
                table_row_len: None,
                table_rows: BTreeMap::new(),
                upload: true,
            },
        );
        self
    }

    fn table(mut self, index: u8, row_len: usize) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value: Vec::new(),
                writable: true,
                table_row_len: Some(row_len),
                table_rows: BTreeMap::new(),
                upload: false,
            },
        );
        self
    }

    fn read_only_table(mut self, index: u8, row_len: usize) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value: Vec::new(),
                writable: false,
                table_row_len: Some(row_len),
                table_rows: BTreeMap::new(),
                upload: false,
            },
        );
        self
    }
}

fn entity_from_definition(class_id: u16, payload: Option<&[u8]>) -> Option<ManagedEntity> {
    let definition = schema::managed_entity(class_id)?;
    let mut entity = ManagedEntity::default();

    for attribute in definition.attributes {
        let table_row_len = match attribute.kind {
            AttributeKind::Scalar { .. } => None,
            AttributeKind::Table { row_length } => Some(row_length),
        };
        let value = match attribute.kind {
            AttributeKind::Table { .. } => Vec::new(),
            AttributeKind::Scalar { length } => {
                let configured = match (payload, attribute.create) {
                    (Some(payload), CreateSource::Required { offset }) => Some(
                        offset
                            .checked_add(length)
                            .and_then(|end| payload.get(offset..end))?
                            .to_vec(),
                    ),
                    (Some(payload), CreateSource::Optional { offset }) => offset
                        .checked_add(length)
                        .and_then(|end| payload.get(offset..end))
                        .map(ToOwned::to_owned),
                    _ => None,
                };
                configured.unwrap_or_else(|| {
                    if attribute.default.is_empty() {
                        vec![0; length]
                    } else {
                        attribute.default.to_vec()
                    }
                })
            }
        };
        entity.attributes.insert(
            attribute.index,
            Attribute {
                value,
                writable: attribute.access == AttributeAccess::ReadWrite,
                table_row_len,
                table_rows: BTreeMap::new(),
                upload: attribute.upload,
            },
        );
    }
    Some(entity)
}

fn priority_queue_entity(related_port: u16, priority: u16) -> ManagedEntity {
    let mut related = Vec::with_capacity(4);
    related.extend_from_slice(&related_port.to_be_bytes());
    related.extend_from_slice(&priority.to_be_bytes());

    ManagedEntity::default()
        .read_only(1, vec![1])
        .read_only(2, 0xffffu16.to_be_bytes().to_vec())
        .read_write(3, 4u16.to_be_bytes().to_vec())
        .read_write(6, related)
        .read_write(7, 0u16.to_be_bytes().to_vec())
        .read_write(8, vec![1])
        .read_write(9, 0u16.to_be_bytes().to_vec())
        .read_write(10, 0u32.to_be_bytes().to_vec())
        .read_write(11, 0xffffu16.to_be_bytes().to_vec())
        .read_write(12, 0u16.to_be_bytes().to_vec())
}

fn mac_bridge_port_filter_preassign_entity() -> ManagedEntity {
    entity_from_definition(CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA, None)
        .expect("filter preassign schema is registered")
}

fn omci_capability_entity(enhanced_security: bool) -> ManagedEntity {
    let mut entity = entity_from_definition(CLASS_OMCI, None).expect("OMCI schema is registered");
    let class_table = entity.attributes.get_mut(&1).expect("OMCI class table");
    /*
     * Class 351 lies in the vendor-specific range 350..399. Huawei OLTs create it without
     * checking this table; advertising it could invite another vendor's layout.
     */
    for definition in schema::MANAGED_ENTITIES.iter().filter(|definition| {
        (enhanced_security || definition.class_id != CLASS_ENHANCED_SECURITY_CONTROL)
            && definition.class_id != CLASS_VENDOR_351
    }) {
        let row = definition.class_id.to_be_bytes().to_vec();
        class_table.table_rows.insert(row.clone(), row);
    }

    let message_table = entity.attributes.get_mut(&2).expect("OMCI message table");
    for action in 0..32u8 {
        if schema::MANAGED_ENTITIES
            .iter()
            .any(|definition| definition.supports_action(action))
        {
            message_table.table_rows.insert(vec![action], vec![action]);
        }
    }
    entity
}

#[derive(Clone, Debug)]
pub struct Mib {
    entities: BTreeMap<(u16, u16), ManagedEntity>,
    autonomous_defaults: BTreeMap<(u16, u16), ManagedEntity>,
    known_classes: BTreeSet<u16>,
    olt_created: BTreeSet<(u16, u16)>,
    configured_priority_queues: BTreeSet<u16>,
    gem_queue_bindings: BTreeMap<u16, (u16, u16)>,
    dynamic_classes: BTreeSet<u16>,
    table_snapshot: Option<TableSnapshot>,
    upload_snapshot: Vec<UploadRecord>,
    onu_serial: [u8; 8],
    pending_master_session_key: Option<[u8; 16]>,
    attribute_value_changes: Vec<AttributeValueChange>,
    test_results: Vec<TestResultNotification>,
    transceiver: Option<TransceiverDiagnostics>,
    enhanced_security: bool,
    psk: Option<[u8; 16]>,
}

#[derive(Clone, Debug)]
struct TableSnapshot {
    class_id: u16,
    entity_id: u16,
    attribute_mask: u16,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct UploadRecord {
    class_id: u16,
    entity_id: u16,
    attribute_mask: u16,
    values: Vec<u8>,
}

fn debug_dump_attribute_is_sensitive(class_id: u16, attribute_index: u8) -> bool {
    match class_id {
        // CTC LOID authentication: attr 2 = LOID, attr 3 = password.
        CLASS_CTC_LOID_AUTH => matches!(attribute_index, 2 | 3),
        // ONU-G mirrors the same credentials in attr 10 (LOID) and attr 11 (password).
        CLASS_ONU_G => matches!(attribute_index, 10 | 11),
        // Enhanced security control: OLT/ONU challenges, responses and derived keys.
        CLASS_ENHANCED_SECURITY_CONTROL => {
            matches!(attribute_index, 2 | 5 | 6 | 7 | 10 | 11)
        }
        _ => false,
    }
}

impl Mib {
    /// Render the simulated MIB as text for offline analysis.
    ///
    /// Pure in-memory formatter: credentials (Class 65530 LOID/password and
    /// Class 256 attr 10/11) and enhanced-security challenge/response/key
    /// material (Class 332 attributes 2/5/6/7/10/11) are replaced with
    /// `[redacted len=N]`. File I/O, signals and logging live in the FFI /
    /// daemon boundary.
    pub fn format_debug_dump(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "# pon-omcid MIB dump ({} entities)", self.entities.len());
        for (&(class, id), entity) in &self.entities {
            let _ = writeln!(out, "class {class} entity {id:#06x}");
            for (index, attr) in &entity.attributes {
                if debug_dump_attribute_is_sensitive(class, *index) {
                    let _ = writeln!(out, "  attr {index}: [redacted len={}]", attr.value.len());
                    for (row_index, (key, row)) in attr.table_rows.iter().enumerate() {
                        let _ = writeln!(
                            out,
                            "    row #{row_index}: [redacted len={}] (key len={})",
                            row.len(),
                            key.len()
                        );
                    }
                    continue;
                }
                let hex: String = attr.value.iter().map(|b| format!("{b:02x}")).collect();
                let _ = writeln!(out, "  attr {index}: {hex}");
                if !attr.table_rows.is_empty() {
                    for (key, row) in &attr.table_rows {
                        let kh: String = key.iter().map(|b| format!("{b:02x}")).collect();
                        let rh: String = row.iter().map(|b| format!("{b:02x}")).collect();
                        let _ = writeln!(out, "    row[{kh}]: {rh}");
                    }
                }
            }
        }
        out
    }

    pub fn from_identity(identity: &IdentityConfig) -> Self {
        let onu_serial: [u8; 8] = identity
            .onu_g_serial()
            .try_into()
            .expect("onu_g_serial always returns eight bytes");
        let mut mib = Self {
            entities: BTreeMap::new(),
            autonomous_defaults: BTreeMap::new(),
            known_classes: BTreeSet::new(),
            olt_created: BTreeSet::new(),
            configured_priority_queues: BTreeSet::new(),
            gem_queue_bindings: BTreeMap::new(),
            dynamic_classes: BTreeSet::new(),
            table_snapshot: None,
            upload_snapshot: Vec::new(),
            onu_serial,
            pending_master_session_key: None,
            attribute_value_changes: Vec::new(),
            test_results: Vec::new(),
            transceiver: None,
            enhanced_security: !identity.disable_enhanced_security,
            psk: identity.psk,
        };

        let onu_data = ManagedEntity::default().read_write(1, vec![0]);
        mib.insert(CLASS_ONU_DATA, 0, onu_data);

        // Image0 is running; no alternate OMCI-managed image is provisioned.
        let image_version = fixed_width(&identity.software_version, 14);
        mib.insert(
            CLASS_SOFTWARE_IMAGE,
            0,
            ManagedEntity::default()
                .read_only(1, image_version.clone())
                .read_only(2, vec![1])
                .read_only(3, vec![1])
                .read_only(4, vec![1]),
        );
        mib.insert(
            CLASS_SOFTWARE_IMAGE,
            1,
            ManagedEntity::default()
                .read_only(1, image_version)
                .read_only(2, vec![0])
                .read_only(3, vec![0])
                .read_only(4, vec![0]),
        );

        let onu_g = ManagedEntity::default()
            .read_only(1, fixed_width(&identity.vendor_id, 4))
            .read_only(2, fixed_width(&identity.hardware_version, 14))
            .read_only(3, onu_serial.to_vec())
            // Option 2 advertises priority-controlled scheduling with rate-controlled shaping.
            .read_only(4, vec![0x02])
            .read_only(5, vec![0])
            .read_write(6, vec![0])
            .read_write(7, vec![0])
            .read_only(8, vec![0])
            .read_only(9, vec![0])
            .read_only(10, fixed_width(&identity.loid, 24))
            .read_only(11, fixed_width(&identity.loid_password, 12))
            .read_write(12, vec![0])
            .read_only(13, vec![0]);
        mib.insert(CLASS_ONU_G, 0, onu_g);

        // ONU2-G capabilities mirror the autonomous T-CONT, queue, and GEM capacity below.
        let onu2_g = ManagedEntity::default()
            .read_only(1, fixed_width(&identity.equipment_id, 20))
            .read_only(2, vec![identity.omcc_version])
            .read_only(3, vec![0, 0])
            .read_only(4, vec![1])
            .read_write(5, vec![1])
            .read_only(6, UPSTREAM_PRIORITY_QUEUE_COUNT.to_be_bytes().to_vec())
            .read_only(7, vec![TCONT_COUNT as u8])
            .read_only(8, vec![1])
            .read_only(9, TOTAL_GEM_PORT_COUNT.to_be_bytes().to_vec())
            .read_only(10, vec![0; 4])
            .read_only(11, ONU2_G_CONNECTIVITY_CAPABILITY.to_be_bytes().to_vec())
            .read_write(12, vec![0])
            // The native backend provides fixed T-CONT queue associations.
            .read_only(13, 0u16.to_be_bytes().to_vec())
            .read_write(14, 1u16.to_be_bytes().to_vec());
        mib.insert(CLASS_ONU2_G, 0, onu2_g);

        // OpenWrt owns the physical LAN bridge; OMCI presents the PON-facing VEIP.

        let ani = ManagedEntity::default()
            .read_only(1, vec![1])
            .read_only(2, TCONT_COUNT.to_be_bytes().to_vec())
            .read_write(3, ANI_G_GEM_BLOCK_LENGTH.to_be_bytes().to_vec())
            .read_only(4, vec![0])
            .read_only(5, vec![0])
            .read_write(6, vec![5])
            .read_write(7, vec![9])
            .read_write(8, vec![0])
            .read_write(9, vec![0])
            .read_only(10, ANI_G_OPTICAL_UNSUPPORTED.to_be_bytes().to_vec())
            .read_write(11, vec![0xff])
            .read_write(12, vec![0xff])
            .read_only(13, ANI_G_RESPONSE_TIME_NS.to_be_bytes().to_vec())
            .read_only(14, ANI_G_OPTICAL_UNSUPPORTED.to_be_bytes().to_vec())
            .read_write(15, vec![0x81])
            .read_write(16, vec![0x81]);
        mib.insert(CLASS_ANI_G, 0x8001, ani);

        // ONU power shedding is an autonomous singleton with zeroed timers.
        mib.insert(
            CLASS_ONU_POWER_SHEDDING,
            0,
            ManagedEntity::default()
                .read_write(1, 0u16.to_be_bytes().to_vec())
                .read_write(2, 0u16.to_be_bytes().to_vec())
                .read_write(4, 0u16.to_be_bytes().to_vec())
                .read_write(5, 0u16.to_be_bytes().to_vec())
                .read_write(6, 0u16.to_be_bytes().to_vec())
                .read_write(7, 0u16.to_be_bytes().to_vec())
                .read_write(8, 0u16.to_be_bytes().to_vec())
                .read_write(9, 0u16.to_be_bytes().to_vec())
                .read_write(10, 0u16.to_be_bytes().to_vec())
                .read_write(11, 0u16.to_be_bytes().to_vec())
                .read_only(12, vec![0]),
        );

        let ctc_auth = ManagedEntity::default()
            .read_only(1, fixed_width(&identity.operator_id, 4))
            .read_only(2, fixed_width(&identity.loid, 24))
            .read_only(3, fixed_width(&identity.loid_password, 12))
            .read_write(4, vec![0]);
        mib.insert(CLASS_CTC_LOID_AUTH, 0, ctc_auth);

        if !identity.disable_enhanced_security {
            /* Class 332 negotiates cryptographic capabilities and key length for each O5 epoch. */
            mib.insert(
                CLASS_ENHANCED_SECURITY_CONTROL,
                0,
                ManagedEntity::default()
                    .read_write(1, vec![0; 16])
                    .table(2, 17)
                    .read_write(3, vec![0])
                    .read_only(4, vec![1])
                    .read_only_table(5, 16)
                    .read_only_table(6, 16)
                    .table(7, 17)
                    .read_write(8, vec![0])
                    .read_only(9, vec![0])
                    .read_only(10, vec![0; 16])
                    .table(11, 18)
                    .read_only(12, 128u16.to_be_bytes().to_vec()),
            );
        }

        // Business T-CONT entities map to hardware slots1..31; slot0 serves OMCC.
        // XG-PON represents an unassigned Alloc-ID as 0xffff.
        for offset in 0..TCONT_COUNT {
            mib.insert(
                CLASS_TCONT,
                TCONT_FIRST_ENTITY + offset,
                ManagedEntity::default()
                    .read_write(1, 0xffffu16.to_be_bytes().to_vec())
                    .read_only(2, vec![1])
                    .read_write(3, vec![0]),
            );
        }

        // Each T-CONT and Ethernet UNI owns eight priority queues.
        for offset in 0..UPSTREAM_PRIORITY_QUEUE_COUNT {
            let entity_id = TCONT_FIRST_ENTITY + offset;
            let tcont_id = TCONT_FIRST_ENTITY + offset / QUEUES_PER_TCONT;
            let priority = 7 - (offset % QUEUES_PER_TCONT);
            mib.insert(
                CLASS_PRIORITY_QUEUE,
                entity_id,
                priority_queue_entity(tcont_id, priority),
            );
        }
        for offset in 0..TCONT_COUNT {
            let entity_id = TCONT_FIRST_ENTITY + offset;
            mib.insert(
                CLASS_TRAFFIC_SCHEDULER,
                entity_id,
                ManagedEntity::default()
                    .read_write(1, entity_id.to_be_bytes().to_vec())
                    .read_only(2, 0u16.to_be_bytes().to_vec())
                    .read_write(3, vec![1])
                    .read_write(4, vec![0]),
            );
        }

        // G.988 HGU presentation: one PON-facing VEIP.
        mib.insert(
            CLASS_VEIP,
            VEIP_ENTITY,
            ManagedEntity::default()
                .read_write(1, vec![0])
                .read_only(2, vec![0])
                .read_write(3, vec![0; 25])
                .read_write(4, 0xffffu16.to_be_bytes().to_vec())
                .read_only(5, vec![0, 0]),
        );

        mib.insert(
            CLASS_OLT_G,
            0,
            entity_from_definition(CLASS_OLT_G, None).expect("OLT-G schema is registered"),
        );

        mib.insert(
            CLASS_OMCI,
            0,
            omci_capability_entity(!identity.disable_enhanced_security),
        );

        for definition in schema::MANAGED_ENTITIES {
            mib.known_classes.insert(definition.class_id);
            if definition.origin == ManagedEntityOrigin::Olt {
                mib.dynamic_classes.insert(definition.class_id);
            }
        }

        // The MIB Reset template preserves initial attributes of autonomous entities.
        mib.autonomous_defaults = mib.entities.clone();
        mib
    }

    fn insert(&mut self, class_id: u16, entity_id: u16, entity: ManagedEntity) {
        self.known_classes.insert(class_id);
        self.entities.insert((class_id, entity_id), entity);
    }

    pub fn enhanced_security_enabled(&self) -> bool {
        self.enhanced_security
    }

    pub fn dispatch(&mut self, request: &Request<'_>) -> Response {
        if request.class_id == CLASS_ENHANCED_SECURITY_CONTROL && !self.enhanced_security {
            /* The disabled class is absent from the MIB and the OMCI class table, so it is an unknown ME. */
            return Response::new(request, RESULT_UNKNOWN_ME);
        }
        let Some(definition) = schema::managed_entity(request.class_id) else {
            return Response::new(request, RESULT_UNKNOWN_ME);
        };
        debug_assert!(!definition.name.is_empty());
        if !definition.supports_action(request.action) {
            return Response::new(request, RESULT_COMMAND_NOT_SUPPORTED);
        }

        match request.action {
            ACTION_CREATE => self.handle_create(request),
            ACTION_DELETE => self.handle_delete(request),
            ACTION_GET | ACTION_GET_CURRENT_DATA => self.handle_get(request),
            ACTION_GET_ALL_ALARMS => self.handle_get_all_alarms(request),
            ACTION_GET_ALL_ALARMS_NEXT => self.handle_get_all_alarms_next(request),
            ACTION_GET_NEXT => self.handle_get_next(request),
            ACTION_SET => self.handle_set(request),
            ACTION_SET_TABLE => self.handle_set_table(request),
            ACTION_MIB_UPLOAD => self.handle_mib_upload(request),
            ACTION_MIB_UPLOAD_NEXT => self.handle_mib_upload_next(request),
            ACTION_MIB_RESET => self.handle_mib_reset(request),
            ACTION_SYNCHRONIZE_TIME => self.handle_synchronize_time(request),
            ACTION_TEST => self.handle_test(request),
            _ => Response::new(request, RESULT_COMMAND_NOT_SUPPORTED),
        }
    }

    fn entity_error(&self, request: &Request<'_>) -> Response {
        let result = if self.known_classes.contains(&request.class_id) {
            RESULT_UNKNOWN_INSTANCE
        } else {
            RESULT_UNKNOWN_ME
        };
        Response::new(request, result)
    }

    fn handle_create(&mut self, request: &Request<'_>) -> Response {
        if !self.dynamic_classes.contains(&request.class_id) {
            return if self.known_classes.contains(&request.class_id) {
                Response::new(request, RESULT_COMMAND_NOT_SUPPORTED)
            } else {
                Response::new(request, RESULT_UNKNOWN_ME)
            };
        }
        let Some(mut entity) = Self::dynamic_entity(request.class_id, request.payload) else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if request.class_id == CLASS_EXTENDED_VLAN_TAGGING {
            let Some(&assoc_type) = entity.attributes.get(&1).and_then(|attr| attr.value.first())
            else {
                return Response::new(request, RESULT_PROCESSING_ERROR);
            };
            if !matches!(assoc_type, 0..=7 | 9..=12) {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            let Some(table) = entity.attributes.get_mut(&6) else {
                return Response::new(request, RESULT_PROCESSING_ERROR);
            };
            for (outer, inner) in [(0xf8000000u32, 0xf8000000u32),
                                   (0xf8000000, 0xe8000000), (0xe8000000, 0xe8000000)] {
                let mut row = Vec::with_capacity(16);
                for word in [outer, inner, 0x000f0000, 0x000f0000] {
                    row.extend_from_slice(&word.to_be_bytes());
                }
                table.table_rows.insert(row[..8].to_vec(), row);
            }
        }
        if request.class_id == CLASS_IEEE_8021P_MAPPER {
            let Some(&unmarked_mode) = entity
                .attributes
                .get(&10)
                .and_then(|attr| attr.value.first())
            else {
                return Response::new(request, RESULT_PROCESSING_ERROR);
            };
            if unmarked_mode > 1 {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
        }
        if let Some(existing) = self.entities.get(&(request.class_id, request.entity_id)) {
            /* Repeated Create requests recover a lost response; identical content reuses the instance and MIB Data Sync value. */
            let result = if existing == &entity {
                RESULT_SUCCESS
            } else {
                RESULT_INSTANCE_EXISTS
            };
            return Response::new(request, result);
        }
        self.insert(request.class_id, request.entity_id, entity);
        if request.class_id == CLASS_MAC_BRIDGE_PORT_CONFIG_DATA {
            /* Creating Class 47 also creates the same Class 79 entity used by the following filter policy Set. */
            self.insert(
                CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA,
                request.entity_id,
                mac_bridge_port_filter_preassign_entity(),
            );
        }
        self.olt_created
            .insert((request.class_id, request.entity_id));
        self.increment_mib_sync();
        Response::new(request, RESULT_SUCCESS)
    }

    fn handle_delete(&mut self, request: &Request<'_>) -> Response {
        let key = (request.class_id, request.entity_id);
        if !self.entities.contains_key(&key) {
            return self.entity_error(request);
        }
        if !self.olt_created.remove(&key) {
            return Response::new(request, RESULT_COMMAND_NOT_SUPPORTED);
        }
        self.entities.remove(&key);
        if request.class_id == CLASS_MAC_BRIDGE_PORT_CONFIG_DATA {
            self.entities.remove(&(
                CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA,
                request.entity_id,
            ));
        }
        self.increment_mib_sync();
        Response::new(request, RESULT_SUCCESS)
    }

    fn dynamic_entity(class_id: u16, payload: &[u8]) -> Option<ManagedEntity> {
        let definition = schema::managed_entity(class_id)?;
        (definition.origin == ManagedEntityOrigin::Olt)
            .then(|| entity_from_definition(class_id, Some(payload)))?
    }

    fn handle_get_next(&self, request: &Request<'_>) -> Response {
        let Some(snapshot) = self.table_snapshot.as_ref() else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if snapshot.class_id != request.class_id
            || snapshot.entity_id != request.entity_id
            || snapshot.attribute_mask != request.attribute_mask
        {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        let Some(sequence) = request.content.get(0..2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
        else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        let capacity = request.get_next_value_capacity();
        let Some(start) = sequence.checked_mul(capacity) else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if (snapshot.bytes.is_empty() && sequence != 0)
            || (!snapshot.bytes.is_empty() && start >= snapshot.bytes.len())
        {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }
        let end = start.saturating_add(capacity).min(snapshot.bytes.len());
        let Some(chunk) = snapshot.bytes.get(start..end) else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        Response::get_next_success(request, snapshot.attribute_mask, chunk)
            .unwrap_or_else(|_| Response::new(request, RESULT_PARAMETER_ERROR))
    }

    fn handle_mib_upload(&mut self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_DATA || request.entity_id != 0 {
            return self.entity_error(request);
        }
        if self.rebuild_upload_snapshot().is_err() {
            return Response::new(request, RESULT_PROCESSING_ERROR);
        }
        let Ok(count) = u16::try_from(self.upload_snapshot.len()) else {
            return Response::new(request, RESULT_PROCESSING_ERROR);
        };
        Response::mib_upload(request, count)
    }

    fn handle_get_all_alarms(&self, request: &Request<'_>) -> Response {
        Response::get_all_alarms(request, 0)
    }

    fn handle_get_all_alarms_next(&self, request: &Request<'_>) -> Response {
        Response::get_all_alarms_next_empty(request)
    }

    fn handle_mib_upload_next(&self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_DATA || request.entity_id != 0 {
            return self.entity_error(request);
        }
        let sequence = request.attribute_mask as usize;
        let Some(record) = self.upload_snapshot.get(sequence) else {
            return Response::mib_upload_next(request, 0, 0, 0, &[])
                .unwrap_or_else(|_| Response::new(request, RESULT_PROCESSING_ERROR));
        };
        Response::mib_upload_next(
            request,
            record.class_id,
            record.entity_id,
            record.attribute_mask,
            &record.values,
        )
        .unwrap_or_else(|_| Response::new(request, RESULT_PROCESSING_ERROR))
    }

    fn rebuild_upload_snapshot(&mut self) -> Result<(), ()> {
        let mut records = Vec::new();
        for (&(class_id, entity_id), entity) in &self.entities {
            // CTC requires LOID authentication attributes to be read with GET, not MIB Upload.
            if class_id == CLASS_CTC_LOID_AUTH {
                continue;
            }
            let mut mask = 0u16;
            let mut values = Vec::new();
            for (&index, attribute) in &entity.attributes {
                // MIB Upload carries persistent scalar state; PM counters and tables use GET.
                if !attribute.upload || attribute.table_row_len.is_some() {
                    continue;
                }
                let bit = attribute_bit(index).ok_or(())?;
                if attribute.value.len() > BASELINE_UPLOAD_VALUE_CAPACITY {
                    return Err(());
                }
                if !values.is_empty()
                    && values.len() + attribute.value.len() > BASELINE_UPLOAD_VALUE_CAPACITY
                {
                    records.push(UploadRecord {
                        class_id,
                        entity_id,
                        attribute_mask: mask,
                        values,
                    });
                    mask = 0;
                    values = Vec::new();
                }
                mask |= bit;
                values.extend_from_slice(&attribute.value);
            }
            if mask != 0 {
                records.push(UploadRecord {
                    class_id,
                    entity_id,
                    attribute_mask: mask,
                    values,
                });
            }
        }
        self.upload_snapshot = records;
        Ok(())
    }

    fn handle_get(&mut self, request: &Request<'_>) -> Response {
        let Some(entity) = self.entities.get(&(request.class_id, request.entity_id)) else {
            return self.entity_error(request);
        };
        if request.attribute_mask == 0 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        let mut returned_mask = 0u16;
        let mut values = Vec::new();
        let mut table = None;
        for index in 1..=16 {
            let Some(bit) = attribute_bit(index) else {
                continue;
            };
            if request.attribute_mask & bit == 0 {
                continue;
            }
            let Some(attribute) = entity.attributes.get(&index) else {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            };
            if attribute.table_row_len.is_some() {
                if request.attribute_mask.count_ones() != 1 {
                    return Response::new(request, RESULT_PARAMETER_ERROR);
                }
                let bytes = attribute
                    .table_rows
                    .values()
                    .flat_map(|row| row.iter().copied())
                    .collect::<Vec<_>>();
                /* ITU-T G.988: Get on a table returns only the 4-byte total length;
                 * Get-Next paginates snapshot.bytes within get_next_value_capacity(). */
                if values.len() + 4 > request.get_value_capacity() {
                    return Response::new(request, RESULT_PARAMETER_ERROR);
                }
                values.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                table = Some(TableSnapshot {
                    class_id: request.class_id,
                    entity_id: request.entity_id,
                    attribute_mask: bit,
                    bytes,
                });
                returned_mask |= bit;
                continue;
            }
            if values.len() + attribute.value.len() > request.get_value_capacity() {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            returned_mask |= bit;
            values.extend_from_slice(&attribute.value);
        }

        if let Some(snapshot) = table {
            self.table_snapshot = Some(snapshot);
        }
        match Response::get_success(request, returned_mask, &values) {
            Ok(response) => response,
            Err(_) => Response::new(request, RESULT_PARAMETER_ERROR),
        }
    }

    fn handle_set(&mut self, request: &Request<'_>) -> Response {
        let class_known = self.known_classes.contains(&request.class_id);
        let Some(entity) = self
            .entities
            .get_mut(&(request.class_id, request.entity_id))
        else {
            return Response::new(
                request,
                if class_known {
                    RESULT_UNKNOWN_INSTANCE
                } else {
                    RESULT_UNKNOWN_ME
                },
            );
        };
        if request.attribute_mask == 0 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        // Validate every attribute and length before applying the Set atomically.
        let mut cursor = 0usize;
        let mut updates = Vec::<(u8, Vec<u8>, bool)>::new();
        for index in 1..=16 {
            let Some(bit) = attribute_bit(index) else {
                continue;
            };
            if request.attribute_mask & bit == 0 {
                continue;
            }
            let Some(attribute) = entity.attributes.get(&index) else {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            };
            if !attribute.writable {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            }
            let Some(definition) = schema::managed_entity(request.class_id)
                .and_then(|definition| definition.attributes.iter().find(|definition| definition.index == index))
            else {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            };
            let length = match definition.kind {
                AttributeKind::Scalar { length } => length,
                AttributeKind::Table { row_length } => row_length,
            };
            if attribute.table_row_len.is_some() && request.attribute_mask.count_ones() != 1 {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            let Some(end) = cursor.checked_add(length) else {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            };
            let Some(slice) = request.content.get(cursor..end) else {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            };
            if request.class_id == CLASS_EXTENDED_VLAN_TAGGING
                && ((index == 1 && !matches!(slice.first().copied(), Some(0..=7 | 9..=12)))
                    || (index == 5 && slice.first().copied().unwrap_or(u8::MAX) > 8)
                    || (index == 6 && !valid_extended_vlan_row(slice))) {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            if request.class_id == CLASS_IEEE_8021P_MAPPER
                && index == 10 && slice.first().copied().unwrap_or(u8::MAX) > 1 {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            if request.class_id == CLASS_EXTENDED_VLAN_TAGGING && index == 6 {
                let (Some(key_bytes), Some(tail_bytes)) = (slice.get(..8), slice.get(8..)) else {
                    return Response::new(request, RESULT_PARAMETER_ERROR);
                };
                let mut trial = attribute.table_rows.clone();
                let key = key_bytes.to_vec();
                if tail_bytes.iter().all(|byte| *byte == 0xff) {
                    trial.remove(&key);
                } else {
                    trial.insert(key, slice.to_vec());
                }
                if trial.len() > 32 {
                    return Response::new(request, RESULT_PROCESSING_ERROR);
                }
            }
            updates.push((
                index,
                slice.to_vec(),
                attribute.table_row_len.is_some(),
            ));
            cursor = end;
        }

        if request.class_id == CLASS_ENHANCED_SECURITY_CONTROL && request.entity_id == 0 {
            if self.apply_enhanced_security_updates(&updates).is_err() {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            }
            self.increment_mib_sync();
            return Response::set_success(request);
        }

        for (index, value, is_table) in updates {
            let Some(attribute) = entity.attributes.get_mut(&index) else {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            };
            if is_table {
                let (Some(key_bytes), Some(tail_bytes)) = (value.get(..8), value.get(8..)) else {
                    return Response::new(request, RESULT_PARAMETER_ERROR);
                };
                let key = key_bytes.to_vec();
                if tail_bytes.iter().all(|byte| *byte == 0xff) {
                    attribute.table_rows.remove(&key);
                } else {
                    attribute.table_rows.insert(key, value);
                }
            } else {
                attribute.value = value;
            }
        }
        if request.class_id == CLASS_PRIORITY_QUEUE && request.entity_id & 0x8000 != 0 {
            self.configured_priority_queues.insert(request.entity_id);
        }
        self.increment_mib_sync();
        Response::set_success(request)
    }

    fn apply_enhanced_security_updates(
        &mut self,
        updates: &[(u8, Vec<u8>, bool)],
    ) -> Result<(), ()> {
        let mut run_step1 = false;
        let mut run_step2 = false;
        let entity = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .ok_or(())?;

        for (index, value, is_table) in updates {
            match (*index, *is_table) {
                (2 | 7, true) => {
                    /*
                     * Class 332 challenge rows use the first byte as their key, and
                     * row zero clears the table. Rewriting a key replaces its row.
                     */
                    let row_key = *value.first().ok_or(())?;
                    let attribute = entity.attributes.get_mut(index).ok_or(())?;
                    if row_key == 0 {
                        attribute.table_rows.clear();
                    } else {
                        attribute.table_rows.insert(vec![row_key], value.clone());
                    }
                    let status_index = if *index == 2 { 3 } else { 8 };
                    let status = entity
                        .attributes
                        .get_mut(&status_index)
                        .and_then(|attr| attr.value.first_mut())
                        .ok_or(())?;
                    *status = 0;
                }
                (1, false) => {
                    entity.attributes.get_mut(index).ok_or(())?.value = value.clone();
                    let status = entity
                        .attributes
                        .get_mut(&3)
                        .and_then(|attr| attr.value.first_mut())
                        .ok_or(())?;
                    *status = 0;
                }
                (11, true) => {
                    let control = *value.first().ok_or(())?;
                    let row_id = *value.get(1).ok_or(())?;
                    if control > 2
                        || (control != 2 && ((row_id & 63) != 0 || !(1..=2).contains(&(row_id >> 6))))
                    {
                        return Err(());
                    }
                    /*
                     * Broadcast key rows are keyed by the row identifier (key index
                     * and fragment number). Row control bits 2..1 select set row,
                     * clear row, or clear table.
                     */
                    let attribute = entity.attributes.get_mut(index).ok_or(())?;
                    match control & 0x03 {
                        0 => {
                            attribute.table_rows.insert(vec![row_id], value.clone());
                        }
                        1 => {
                            attribute.table_rows.remove(&[row_id][..]);
                        }
                        2 => attribute.table_rows.clear(),
                        _ => return Err(()),
                    }
                }
                (3 | 8, false) if value.first().copied().is_some_and(|v| v <= 1) => {
                    let new_state = *value.first().ok_or(())?;
                    let attribute = entity.attributes.get_mut(index).ok_or(())?;
                    let current = attribute.value.first_mut().ok_or(())?;
                    let rising_edge = *current == 0 && new_state == 1;
                    *current = new_state;
                    run_step1 |= *index == 3 && rising_edge;
                    run_step2 |= *index == 8 && rising_edge;
                }
                _ => return Err(()),
            }
        }

        if run_step1 {
            self.enhanced_security_step1()?;
        }
        if run_step2 {
            self.enhanced_security_step2()?;
        }
        Ok(())
    }

    fn enhanced_security_step1(&mut self) -> Result<(), ()> {
        /*
         * Match Realtek OEM omci_app (mib_EnhancedSecCtl.so):
         * 1) Populate Attr 5 (ONU random challenge table) with 3 x 16 = 48 bytes,
         *    matching Huawei MA5800T's 3-row OLT random challenge table.
         * 2) When no non-zero PSK is configured (unset or explicit all-zero),
         *    return 16 zero bytes in Attr 6 (ONU authentication result table)
         *    instead of failing SET attr 3 with error 9 or returning a non-zero
         *    AES-CMAC([0; 16], ...) digest.
         */
        let psk = self.psk.unwrap_or([0u8; 16]);
        let psk_configured = psk != [0u8; 16];
        let mut onu_challenges = Vec::with_capacity(ENHANCED_SECURITY_ONU_CHALLENGE_ROWS);
        for _ in 0..ENHANCED_SECURITY_ONU_CHALLENGE_ROWS {
            let mut random = [0u8; 16];
            security::fill_random(&mut random).map_err(|_| ())?;
            onu_challenges.push(random);
        }
        let authentication_result = if psk_configured {
            match self.enhanced_security_challenges(2, true) {
                Ok(olt_challenges) => security::authentication_result(
                    &psk,
                    &olt_challenges,
                    &onu_challenges,
                    &[0; 8],
                    true,
                )
                .ok_or(())?,
                Err(()) => [0u8; 16],
            }
        } else {
            [0u8; 16]
        };

        let entity = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .ok_or(())?;
        let onu_table = entity.attributes.get_mut(&5).ok_or(())?;
        onu_table.table_rows.clear();
        for (index, challenge) in onu_challenges.iter().enumerate() {
            onu_table
                .table_rows
                .insert(vec![(index + 1) as u8], challenge.to_vec());
        }
        let result_table = entity.attributes.get_mut(&6).ok_or(())?;
        result_table.table_rows.clear();
        result_table
            .table_rows
            .insert(vec![1], authentication_result.to_vec());

        self.queue_table_avc(5, onu_challenges.len() * 16);
        self.queue_table_avc(6, 16);
        Ok(())
    }

    fn enhanced_security_step2(&mut self) -> Result<(), ()> {
        let psk = self.psk.unwrap_or([0u8; 16]);
        let (Ok(olt_challenges), Ok(onu_challenges)) = (
            self.enhanced_security_challenges(2, true),
            self.enhanced_security_challenges(5, false),
        ) else {
            self.set_enhanced_authentication_state(4);
            return Ok(());
        };
        let expected = security::authentication_result(
            &psk,
            &olt_challenges,
            &onu_challenges,
            &self.onu_serial,
            false,
        )
        .ok_or(())?;
        let received = self
            .entities
            .get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get(&7))
            .and_then(|attribute| attribute.table_rows.values().next())
            .and_then(|row| row.get(1..17));

        let valid = received.is_some_and(|tag| security::constant_time_eq(tag, &expected));
        if !valid {
            self.set_enhanced_authentication_state(4);
            return Ok(());
        }

        let name = security::master_session_key_name(&psk, &olt_challenges, &onu_challenges).ok_or(())?;
        let msk = security::master_session_key(&psk, &olt_challenges, &onu_challenges).ok_or(())?;
        self.entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get_mut(&10))
            .ok_or(())?
            .value = name.to_vec();
        /* State 3 is published after the driver installs the OIK. */
        self.pending_master_session_key = Some(msk);
        Ok(())
    }

    fn enhanced_security_challenges(
        &self,
        attribute_index: u8,
        indexed: bool,
    ) -> Result<Vec<[u8; 16]>, ()> {
        let attribute = self
            .entities
            .get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get(&attribute_index))
            .ok_or(())?;
        let mut challenges = Vec::with_capacity(attribute.table_rows.len());
        for (position, (index, row)) in attribute.table_rows.iter().enumerate() {
            if indexed && index.first().copied().map(usize::from) != Some(position + 1) {
                return Err(());
            }
            let bytes = if indexed {
                row.get(1..17)
            } else {
                row.get(0..16)
            }
            .ok_or(())?;
            challenges.push(bytes.try_into().map_err(|_| ())?);
        }
        if challenges.is_empty() {
            return Err(());
        }
        Ok(challenges)
    }

    fn queue_table_avc(&mut self, attribute_index: u8, byte_length: usize) {
        self.queue_avc(attribute_index, (byte_length as u32).to_be_bytes().to_vec());
    }

    fn queue_avc(&mut self, attribute_index: u8, value: Vec<u8>) {
        let Some(attribute_mask) = attribute_bit(attribute_index) else {
            return;
        };
        self.attribute_value_changes.push(AttributeValueChange {
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask,
            value,
        });
    }

    fn set_enhanced_authentication_state(&mut self, state: u8) {
        if let Some(first) = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get_mut(&9))
            .and_then(|attribute| attribute.value.first_mut())
        {
            *first = state;
        }
        self.queue_avc(9, vec![state]);
    }

    pub fn reset_security_session(&mut self) {
        for key in [(CLASS_ENHANCED_SECURITY_CONTROL, 0), (CLASS_CTC_LOID_AUTH, 0)] {
            if let Some(initial) = self.autonomous_defaults.get(&key) {
                self.entities.insert(key, initial.clone());
            }
        }
        self.pending_master_session_key = None;
        self.attribute_value_changes.clear();
        self.test_results.clear();
    }

    pub fn set_transceiver(&mut self, diagnostics: TransceiverDiagnostics) {
        self.transceiver = Some(diagnostics);
        let rx_level = optical_power_attr_dbm(diagnostics.rx_power_raw).to_be_bytes().to_vec();
        let tx_level = optical_power_attr_dbm(diagnostics.tx_power_raw).to_be_bytes().to_vec();
        for map in [&mut self.entities, &mut self.autonomous_defaults] {
            if let Some(ani) = map.get_mut(&(CLASS_ANI_G, 0x8001)) {
                if let Some(attr) = ani.attributes.get_mut(&10) {
                    attr.value.clone_from(&rx_level);
                }
                if let Some(attr) = ani.attributes.get_mut(&14) {
                    attr.value.clone_from(&tx_level);
                }
            }
        }
    }

    pub fn take_test_results(&mut self) -> Vec<TestResultNotification> {
        std::mem::take(&mut self.test_results)
    }

    pub fn take_pending_master_session_key(&mut self) -> Option<[u8; 16]> {
        self.pending_master_session_key.take()
    }

    pub fn complete_master_session_key_install(&mut self, installed: bool) {
        self.set_enhanced_authentication_state(if installed { 3 } else { 4 });
    }

    pub fn take_attribute_value_changes(&mut self) -> Vec<AttributeValueChange> {
        std::mem::take(&mut self.attribute_value_changes)
    }

    fn handle_set_table(&mut self, request: &Request<'_>) -> Response {
        let class_known = self.known_classes.contains(&request.class_id);
        let Some(entity) = self
            .entities
            .get_mut(&(request.class_id, request.entity_id))
        else {
            return Response::new(
                request,
                if class_known {
                    RESULT_UNKNOWN_INSTANCE
                } else {
                    RESULT_UNKNOWN_ME
                },
            );
        };
        if request.attribute_mask.count_ones() != 1 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        let index = request.attribute_mask.leading_zeros() as u8 + 1;
        let Some(attribute) = entity.attributes.get_mut(&index) else {
            return Response::new(request, RESULT_ATTRIBUTE_FAILED);
        };
        let Some(row_len) = attribute.table_row_len else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if !attribute.writable
            || row_len < 8
            || request.content.is_empty()
            || request.content.len() % row_len != 0
        {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        // Set-table applies rows in wire order using each table's add/delete control field.
        let mut rows = attribute.table_rows.clone();
        for row in request.content.chunks_exact(row_len) {
            if request.class_id == CLASS_EXTENDED_VLAN_TAGGING && index == 6 && !valid_extended_vlan_row(row) {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            let key = row[..8].to_vec();
            if row[8..].iter().all(|byte| *byte == 0xff) {
                rows.remove(&key);
            } else {
                rows.insert(key, row.to_vec());
            }
        }
        if request.class_id == CLASS_EXTENDED_VLAN_TAGGING && index == 6 && rows.len() > 32 {
            return Response::new(request, RESULT_PROCESSING_ERROR);
        }
        attribute.table_rows = rows;
        self.increment_mib_sync();
        Response::set_success(request)
    }

    fn handle_mib_reset(&mut self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_DATA || request.entity_id != 0 {
            return self.entity_error(request);
        }
        let loid_authentication = self.entities.get(&(CLASS_CTC_LOID_AUTH, 0)).cloned();
        self.entities = self.autonomous_defaults.clone();
        // The CTC LOID Authentication ME survives MIB Reset with every attribute unchanged.
        if let Some(entity) = loid_authentication {
            self.entities.insert((CLASS_CTC_LOID_AUTH, 0), entity);
        }
        self.olt_created.clear();
        self.configured_priority_queues.clear();
        self.gem_queue_bindings.clear();
        self.table_snapshot = None;
        self.upload_snapshot.clear();
        self.pending_master_session_key = None;
        self.attribute_value_changes.clear();
        self.test_results.clear();
        Response::new(request, RESULT_SUCCESS)
    }

    fn handle_test(&mut self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ANI_G {
            return Response::new(request, RESULT_COMMAND_NOT_SUPPORTED);
        }
        if !self.entities.contains_key(&(request.class_id, request.entity_id)) {
            return self.entity_error(request);
        }
        let Some(&first) = request.payload.first() else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        /*
         * Match Realtek OEM omci_app + mib_Anig.so (anig_test_handler) and ITU-T G.988
         * 9.2.1 / A.2.18 / A.3.18:
         * - General/OEM layout places test type (0x07 = self-test) in payload[0].
         * - ITU-T G.988 A.2.18 / A.3.18 optical line supervision layout places a 2-byte
         *   test configuration field in payload[0..2] and test type (bits 1..4 = 0x07)
         *   in payload[2] (used by Huawei MA5800T).
         * - Acknowledge immediately with Test Response (result = 0), and queue an
         *   asynchronous Test Result (action 0x1b, same TCI/class/entity/encoding)
         *   carrying 15 bytes (five 3-byte TLVs) for self-test type 0x07:
         *     0x01: power feed voltage (20 mV = SFF voltage_raw / 200)
         *     0x03: received optical power (0.002 dBu = (dBm + 30) * 500, 2's complement)
         *     0x05: mean optical launch power (0.002 dBu = (dBm + 30) * 500, 2's complement)
         *     0x09: laser bias current (2 uA = SFF bias_raw)
         *     0x0c: temperature (1/256 degC = SFF temperature_raw, 2's complement)
         */
        let is_self_test = (first & 0x0f) == ANI_G_TEST_SELF
            || request
                .payload
                .get(2)
                .map_or(false, |&b| (b & 0x0f) == ANI_G_TEST_SELF);
        let mut payload = [0u8; ANI_G_TEST_RESULT_LEN];
        if is_self_test {
            if let Some(diag) = self.transceiver {
                let voltage = diag.voltage_raw / 200;
                let rx_dbu = optical_power_test_dbu(diag.rx_power_raw);
                let tx_dbu = optical_power_test_dbu(diag.tx_power_raw);
                let bias = diag.bias_raw;
                let temperature = diag.temperature_raw as u16;

                payload[0] = 0x01;
                payload[1..3].copy_from_slice(&voltage.to_be_bytes());
                payload[3] = 0x03;
                payload[4..6].copy_from_slice(&rx_dbu.to_be_bytes());
                payload[6] = 0x05;
                payload[7..9].copy_from_slice(&tx_dbu.to_be_bytes());
                payload[9] = 0x09;
                payload[10..12].copy_from_slice(&bias.to_be_bytes());
                payload[12] = 0x0c;
                payload[13..15].copy_from_slice(&temperature.to_be_bytes());
            }
        }
        self.test_results.push(TestResultNotification {
            encoding: request.encoding,
            tci: request.tci,
            class_id: request.class_id,
            entity_id: request.entity_id,
            payload: payload.to_vec(),
        });
        Response::new(request, RESULT_SUCCESS)
    }

    fn handle_synchronize_time(&self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_G || request.entity_id != 0 {
            return self.entity_error(request);
        }
        Response::synchronize_time_success(request)
    }

    fn increment_mib_sync(&mut self) {
        if let Some(sync) = self
            .entities
            .get_mut(&(CLASS_ONU_DATA, 0))
            .and_then(|entity| entity.attributes.get_mut(&1))
            .and_then(|attribute| attribute.value.first_mut())
        {
            // G.988 MIB Data Sync cycles through 1..255; zero represents reset state.
            *sync = if *sync == 255 { 1 } else { *sync + 1 };
        }
    }

    pub fn loid_auth_status(&self) -> u8 {
        self.entities
            .get(&(CLASS_CTC_LOID_AUTH, 0))
            .and_then(|entity| entity.attributes.get(&4))
            .and_then(|attribute| attribute.value.first())
            .copied()
            .unwrap_or(0)
    }

    pub fn provisioning_snapshot(&self) -> ProvisioningSnapshot {
        let mut snapshot = ProvisioningSnapshot::default();
        if self.entities.get(&(CLASS_VEIP, VEIP_ENTITY))
            .and_then(|entity| entity.attributes.get(&1))
            .map(|attribute| attribute.value.as_slice()) == Some(&[1]) {
            return snapshot;
        }
        let mut tcont_alloc = BTreeMap::<u16, u16>::new();
        let mut gem_id_by_entity = BTreeMap::<u16, u16>::new();
        let mut unicast_by_entity = BTreeMap::<u16, DataPathCandidate>::new();
        let mut multicast_by_iwtp = BTreeMap::<u16, DataPathCandidate>::new();
        let mut mapper_paths = BTreeMap::<(u16, u16, Option<u16>), DataPathCandidate>::new();
        let mut bridge_paths = BTreeMap::<u16, Vec<DataPathCandidate>>::new();
        use super::provisioning::VlanProfile;
        let mut profiles = BTreeMap::<(u16, u16), u16>::new();
        for (&(class, id), entity) in &self.entities {
            if class != CLASS_EXTENDED_VLAN_TAGGING { continue; }
            let attr = |i| entity.attributes.get(&i).map(|a| a.value.as_slice());
            let Some(assoc_type) = attr(1).and_then(|v| v.first()).copied() else {
                continue;
            };
            let class = match assoc_type {
                0 => CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
                1 => CLASS_IEEE_8021P_MAPPER,
                2 => CLASS_PPTP_ETHERNET_UNI,
                5 => CLASS_GEM_INTERWORKING_TP,
                6 => CLASS_MULTICAST_GEM_INTERWORKING_TP,
                10 => CLASS_VEIP,
                _ => continue,
            };
            let (Some(assoc_ptr), Some(input_tpid), Some(output_tpid), Some(downstream_mode), Some(dscp), Some(table)) = (
                attr(7).and_then(be_u16),
                attr(3).and_then(be_u16),
                attr(4).and_then(be_u16),
                attr(5).and_then(|v| v.first()).copied(),
                attr(8).and_then(|v| <[u8; 24]>::try_from(v).ok()),
                entity.attributes.get(&6),
            ) else {
                continue;
            };
            let rows = table
                .table_rows
                .values()
                .filter_map(|row| <[u8; 16]>::try_from(row.as_slice()).ok())
                .collect();
            profiles.insert((class, assoc_ptr), id);
            snapshot.vlan_profiles.push(VlanProfile {
                entity_id: id,
                input_tpid,
                output_tpid,
                downstream_mode,
                dscp,
                rows,
            });
        }
        let profile = |class, id| profiles.get(&(class, id)).copied();
        let mut uni_profiles = BTreeMap::<u16, [Option<u16>; 2]>::new();
        for (&(class, id), entity) in &self.entities {
            if class != CLASS_MAC_BRIDGE_PORT_CONFIG_DATA { continue; }
            let attr = |i| entity.attributes.get(&i).map(|a| a.value.as_slice());
            let Some(tp_type) = attr(3).and_then(|v| v.first()).copied() else {
                continue;
            };
            let tp_class = match tp_type { 1 => CLASS_PPTP_ETHERNET_UNI, 11 => CLASS_VEIP, _ => continue };
            let (Some(bridge_id), Some(tp_ptr)) = (attr(1).and_then(be_u16), attr(4).and_then(be_u16)) else {
                continue;
            };
            uni_profiles.insert(bridge_id, [profile(tp_class, tp_ptr), profile(class, id)]);
        }

        if let Some(olt) = self.entities.get(&(CLASS_OLT_G, 0)) {
            snapshot.olt_vendor_id = olt
                .attributes
                .get(&1)
                .map(|attribute| omci_text(&attribute.value))
                .unwrap_or_default();
            snapshot.olt_equipment_id = olt
                .attributes
                .get(&2)
                .map(|attribute| omci_text(&attribute.value))
                .unwrap_or_default();
            snapshot.olt_version = olt
                .attributes
                .get(&3)
                .map(|attribute| omci_text(&attribute.value))
                .unwrap_or_default();
        }

        if let Some(security) = self.entities.get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0)) {
            snapshot.enhanced_security = true;
            /* Row identifier bits 7..6 carry the key index; bits 3..0 the fragment number. */
            snapshot.broadcast_key_indexes = security
                .attributes
                .get(&11)
                .map(|table| {
                    table
                        .table_rows
                        .keys()
                        .filter_map(|row| row.first().map(|byte| byte >> 6))
                        .collect()
                })
                .unwrap_or_default();
        }

        for (&(class_id, entity_id), entity) in &self.entities {
            if class_id != CLASS_TCONT {
                continue;
            }
            let Some(alloc) = entity
                .attributes
                .get(&1)
                .and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            if alloc != 0xffff {
                tcont_alloc.insert(entity_id, alloc);
            }
        }
        snapshot.configured_tconts = tcont_alloc.len();

        /* The GEM CTP entity ID is the pointer stored by 802.1p mapper and GEM IWTP entities. */
        for (&(class_id, entity_id), entity) in &self.entities {
            if class_id != CLASS_GEM_PORT_NETWORK_CTP {
                continue;
            }
            let gem_id = entity
                .attributes
                .get(&1)
                .and_then(|attr| be_u16(&attr.value));
            let tcont = entity
                .attributes
                .get(&2)
                .and_then(|attr| be_u16(&attr.value));
            let direction = entity
                .attributes
                .get(&3)
                .and_then(|attr| attr.value.first())
                .copied();
            if let Some(gem_id) = gem_id {
                gem_id_by_entity.insert(entity_id, gem_id);
            }
            if let (Some(gem_id), Some(direction @ 1..=3)) = (gem_id, direction) {
                let alloc_id = if direction & 1 != 0 {
                    tcont.and_then(|id| tcont_alloc.get(&id).copied())
                } else {
                    Some(u16::MAX)
                };
                if let Some(alloc_id) = alloc_id {
                    unicast_by_entity.insert(
                        entity_id,
                        DataPathCandidate {
                            alloc_id,
                            gem_id,
                            vlan_id: DATA_PATH_VLAN_ANY,
                            pbit_mask: if direction & 1 != 0 { u8::MAX } else { 0 },
                            downstream_pbits: if direction & 2 != 0 { u8::MAX } else { 0 },
                            multicast: false,
                            vlan_profiles: [None; 5],
                            vlan_exclude: 0, unmarked_mode: 0, default_priority: 0, mapper_dscp: [0; 24],
                        },
                    );
                }
            }
        }

        /*
         * Class 281 attribute 1 points to a GEM Port Network CTP. That GEM uses
         * multicast type and the downstream channel, deriving membership directly
         * from the CTP.
         */
        for (&(class_id, iwtp_id), iwtp) in &self.entities {
            if class_id != CLASS_MULTICAST_GEM_INTERWORKING_TP {
                continue;
            }
            let Some(ctp_entity) = iwtp.attributes.get(&1).and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            let Some(&gem_id) = gem_id_by_entity.get(&ctp_entity) else {
                continue;
            };
            multicast_by_iwtp.insert(
                iwtp_id,
                DataPathCandidate {
                    alloc_id: u16::MAX,
                    gem_id,
                    vlan_id: DATA_PATH_VLAN_ANY,
                    pbit_mask: u8::MAX,
                    downstream_pbits: u8::MAX,
                    multicast: true,
                    vlan_profiles: [None, None, None,
                        None, profile(CLASS_MULTICAST_GEM_INTERWORKING_TP, iwtp_id)],
                    vlan_exclude: 0, unmarked_mode: 0, default_priority: 0, mapper_dscp: [0; 24],
                },
            );
        }

        /*
         * 802.1p mapper attributes 2..9 point to GEM IWTPs for P-bits 0..7.
         * A direct GEM CTP entity ID is also a valid mapping form.
         */
        for (&(class_id, mapper_id), mapper) in &self.entities {
            if class_id != CLASS_IEEE_8021P_MAPPER {
                continue;
            }
            for pbit in 0..8u8 {
                let Some(pointer) = mapper
                    .attributes
                    .get(&(pbit + 2))
                    .and_then(|attr| be_u16(&attr.value))
                else {
                    continue;
                };
                if pointer == 0xffff {
                    continue;
                }
                let ctp_entity = self
                    .entities
                    .get(&(CLASS_GEM_INTERWORKING_TP, pointer))
                    .and_then(|entity| entity.attributes.get(&1))
                    .and_then(|attr| be_u16(&attr.value))
                    .unwrap_or(pointer);
                if let Some(path) = unicast_by_entity.get(&ctp_entity) {
                    let iwtp_profile = profile(CLASS_GEM_INTERWORKING_TP, pointer);
                    let unmarked_raw = mapper
                        .attributes
                        .get(&10)
                        .and_then(|a| a.value.first())
                        .copied()
                        .unwrap_or(0);
                    let default_prio = mapper
                        .attributes
                        .get(&12)
                        .and_then(|a| a.value.first())
                        .copied()
                        .unwrap_or(0);
                    let mapper_dscp = mapper
                        .attributes
                        .get(&11)
                        .and_then(|a| <[u8; 24]>::try_from(a.value.as_slice()).ok())
                        .unwrap_or([0; 24]);
                    let mapped = mapper_paths
                        .entry((mapper_id, path.gem_id, iwtp_profile))
                        .or_insert_with(|| {
                            let mut mapped = path.clone();
                            mapped.pbit_mask = 0;
                            mapped.vlan_profiles[3] = profile(CLASS_IEEE_8021P_MAPPER, mapper_id);
                            mapped.vlan_profiles[4] = iwtp_profile;
                            mapped.unmarked_mode = if unmarked_raw == 0 { 1 } else { 2 };
                            mapped.default_priority = default_prio & 7;
                            mapped.mapper_dscp = mapper_dscp;
                            mapped
                        });
                    mapped.pbit_mask |= path.pbit_mask & (1 << pbit);
                }
            }
            if mapper.attributes.get(&13).and_then(|a| a.value.first()).copied() == Some(7)
                && mapper.attributes.get(&1).and_then(|a| be_u16(&a.value)) == Some(VEIP_ENTITY) {
                snapshot.data_paths.extend(mapper_paths.iter()
                    .filter(|((id, _, _), _)| *id == mapper_id)
                    .map(|(_, path)| {
                        let mut direct = path.clone();
                        direct.vlan_profiles[0] = profile(CLASS_VEIP, VEIP_ENTITY);
                        direct
                    }));
            }
        }

        /*
         * MAC bridge TP type 3 resolves through an 802.1p mapper, type 5 through
         * GEM IWTP, and type 6 through Multicast GEM IWTP. Each path ends at a GEM CTP.
         */
        for (&(class_id, entity_id), bridge) in &self.entities {
            if class_id != CLASS_MAC_BRIDGE_PORT_CONFIG_DATA {
                continue;
            }
            let tp_type = bridge
                .attributes
                .get(&3)
                .and_then(|attr| attr.value.first())
                .copied();
            let pointer = bridge
                .attributes
                .get(&4)
                .and_then(|attr| be_u16(&attr.value));
            let Some(pointer) = pointer else {
                continue;
            };

            let mut paths = match tp_type {
                Some(3) => mapper_paths
                    .iter()
                    .filter(|((mapper_id, _, _), _)| *mapper_id == pointer)
                    .map(|(_, path)| path.clone())
                    .collect::<Vec<_>>(),
                Some(5) => self
                    .entities
                    .get(&(CLASS_GEM_INTERWORKING_TP, pointer))
                    .and_then(|entity| entity.attributes.get(&1))
                    .and_then(|attr| be_u16(&attr.value))
                    .and_then(|ctp_entity| unicast_by_entity.get(&ctp_entity))
                    .cloned()
                    .into_iter()
                    .collect::<Vec<_>>(),
                Some(6) => multicast_by_iwtp
                    .get(&pointer)
                    .cloned()
                    .into_iter()
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            let Some(bridge) = bridge.attributes.get(&1).and_then(|a| be_u16(&a.value)) else {
                continue;
            };
            let uni = uni_profiles.get(&bridge).copied().unwrap_or([
                profile(CLASS_VEIP, VEIP_ENTITY), None]);
            for path in &mut paths {
                path.vlan_profiles[..2].copy_from_slice(&uni);
                path.vlan_profiles[2] = profile(CLASS_MAC_BRIDGE_PORT_CONFIG_DATA, entity_id);
                if tp_type == Some(5) {
                    path.vlan_profiles[4] = profile(CLASS_GEM_INTERWORKING_TP, pointer);
                }
            }
            if !paths.is_empty() {
                bridge_paths.insert(entity_id, paths);
            }
        }

        let bridged_multicast = bridge_paths.values().flatten()
            .filter(|path| path.multicast).map(|path| path.gem_id).collect::<BTreeSet<_>>();
        /* A VLAN filter and the same-entity ANI bridge port select the GEM path together. */
        for (entity_id, paths) in bridge_paths {
            let Some(filter) = self.entities.get(&(CLASS_VLAN_TAGGING_FILTER, entity_id)) else {
                snapshot.data_paths.extend(paths);
                continue;
            };
            let operation = filter
                .attributes
                .get(&2)
                .and_then(|attr| attr.value.first())
                .copied()
                .unwrap_or(0);
            /* The original VLAN rule generator normalizes Forward Operation first. */
            let mode = match operation {
                0x00 | 0x05 | 0x09 | 0x0d => 0,
                0x01 => 1,
                0x02 | 0x06 | 0x0a | 0x0e => 2,
                0x03 | 0x0f | 0x1c => 3,
                0x07 | 0x11 | 0x1e => 4,
                0x0b | 0x13 | 0x20 => 5,
                0x04 | 0x10 | 0x1d => 6,
                0x08 | 0x12 | 0x1f => 7,
                0x0c | 0x14 | 0x21 => 8,
                _ => continue,
            };
            if mode <= 2 {
                snapshot.data_paths.extend(paths.into_iter().map(|mut path| {
                    path.vlan_id = match mode {
                        1 => DATA_PATH_VLAN_UNTAGGED,
                        2 => DATA_PATH_VLAN_TAGGED,
                        _ => DATA_PATH_VLAN_ANY,
                    };
                    path
                }));
                continue;
            }
            if mode <= 5 {
                snapshot.data_paths.extend(paths.iter().cloned().map(|mut path| {
                    path.vlan_id = DATA_PATH_VLAN_UNTAGGED;
                    path
                }));
            }
            let count = filter
                .attributes
                .get(&3)
                .and_then(|attr| attr.value.first())
                .copied()
                .unwrap_or(0)
                .min(12) as usize;
            let Some(list) = filter.attributes.get(&1) else {
                continue;
            };
            for entry in list.value.chunks_exact(2).take(count) {
                let tci = u16::from_be_bytes([entry[0], entry[1]]);
                for path in &paths {
                    let mut path = path.clone();
                    if matches!(mode, 3 | 5 | 6 | 8) {
                        path.vlan_id = tci & 0x0fff;
                        if path.vlan_id == 4095 { continue; }
                    } else {
                        path.vlan_id = DATA_PATH_VLAN_TAGGED;
                    }
                    if matches!(mode, 4 | 5 | 7 | 8) {
                        path.vlan_exclude |= !(1 << ((tci >> 13) & 7));
                        path.downstream_pbits &= 1 << ((tci >> 13) & 7);
                    }
                    snapshot.data_paths.push(path);
                }
            }
        }

        /*
         * Class 281 activates its downstream GEM at creation time. Existing bridge
         * paths preserve concrete VIDs; DATA_PATH_VLAN_ANY represents GEM-wide delivery.
         */
        for path in multicast_by_iwtp.into_values() {
            if !bridged_multicast.contains(&path.gem_id) && !snapshot
                .data_paths
                .iter()
                .any(|current| current.multicast && current.gem_id == path.gem_id)
            {
                snapshot.data_paths.push(path);
            }
        }

        for (&(class_id, _), entity) in &self.entities {
            match class_id {
                CLASS_GEM_PORT_NETWORK_CTP => {
                    snapshot.gem_ports += 1;
                }
                CLASS_GEM_INTERWORKING_TP | CLASS_MULTICAST_GEM_INTERWORKING_TP => {
                    snapshot.gem_interworking_tps += 1;
                }
                CLASS_EXTENDED_VLAN_TAGGING => {
                    if let Some(table) = entity.attributes.get(&6) {
                        snapshot.vlan_rules += table.table_rows.len();
                        for row in table.table_rows.values() {
                            collect_extended_vlan_ids(row, &mut snapshot.vlan_ids);
                        }
                    }
                }
                CLASS_VLAN_TAGGING_FILTER => {
                    let count = entity
                        .attributes
                        .get(&3)
                        .and_then(|attr| attr.value.first())
                        .copied()
                        .unwrap_or(0)
                        .min(12) as usize;
                    snapshot.vlan_rules += count;
                }
                _ => {}
            }
        }
        snapshot.data_paths.retain(|path| path.downstream_pbits != 0 ||
            (if path.vlan_profiles[2].is_none() { path.pbit_mask & !path.vlan_exclude != 0 }
             else { path.pbit_mask != 0 && path.vlan_exclude != 255 }));
        snapshot.data_paths.sort_by_key(|path| {
            (
                path.multicast,
                path.vlan_id,
                path.alloc_id,
                path.gem_id,
                path.pbit_mask,
                path.downstream_pbits,
            )
        });
        snapshot.data_paths.dedup();
        /*
         * A VLAN Tagging Filter gains its role from the associated MAC bridge port.
         * The resolved GEM or Class 281 reference classifies unicast and multicast VLANs.
         */
        for path in &snapshot.data_paths {
            if !(1..=4094).contains(&path.vlan_id) {
                continue;
            }
            if path.multicast {
                snapshot.multicast_vlan_ids.insert(path.vlan_id);
            } else {
                snapshot.vlan_ids.insert(path.vlan_id);
            }
        }

        /*
         * Class 309 becomes active for a UNI through a Class 310 reference. ACL rows
         * describe downstream GEM, VLAN, and group ranges; upstream TCI and tag control
         * describe Report/Leave tagging on the unicast GEM.
         */
        for (&(class_id, _), subscriber) in &self.entities {
            if class_id != CLASS_MULTICAST_SUBSCRIBER_CONFIG {
                continue;
            }
            let Some(profile_id) = subscriber
                .attributes
                .get(&2)
                .and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            let Some(profile) = self
                .entities
                .get(&(CLASS_MULTICAST_OPERATIONS_PROFILE, profile_id))
            else {
                continue;
            };
            for index in [7u8, 8] {
                let Some(table) = profile.attributes.get(&index) else {
                    continue;
                };
                for row in table.table_rows.values() {
                    collect_multicast_acl_vlan_id(row, &mut snapshot.multicast_vlan_ids);
                }
            }
            let Some(tag_control) = profile
                .attributes
                .get(&5)
                .and_then(|attr| attr.value.first())
                .copied()
            else {
                continue;
            };
            if tag_control > 3 {
                continue;
            }
            snapshot.igmp_upstream_tag_controls.insert(tag_control);
            if tag_control == 0 {
                continue;
            }
            let Some(tci) = profile
                .attributes
                .get(&4)
                .and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            let vlan_id = tci & 0x0fff;
            if (1..=4094).contains(&vlan_id) {
                snapshot.igmp_upstream_vlan_ids.insert(vlan_id);
            }
        }
        snapshot
    }

    /// Single-line provisioning derivation summary for deduplicated syslog output.
    pub fn provisioning_summary(&self) -> String {
        let snapshot = self.provisioning_snapshot();
        format!(
            "provisioning: tconts={} gem_ports={} iwtps={} vlan_rules={} data_paths={} unicast_vlans={} multicast_vlans={} igmp_vlans={}",
            snapshot.configured_tconts,
            snapshot.gem_ports,
            snapshot.gem_interworking_tps,
            snapshot.vlan_rules,
            snapshot.data_paths.len(),
            snapshot.vlan_ids.len(),
            snapshot.multicast_vlan_ids.len(),
            snapshot.igmp_upstream_vlan_ids.len(),
        )
    }

    pub fn update_queue_bindings(&mut self, request: &Request<'_>) -> Result<(), i32> {
        let previous_queues: BTreeSet<_> = self.gem_queue_bindings.values()
            .map(|&(queue, _)| queue).collect();
        let scheduling = |id| -> Result<(bool, u16), i32> {
            let queue = self.entities.get(&(CLASS_PRIORITY_QUEUE, id)).ok_or(-22)?;
            let related = queue
                .attributes
                .get(&6)
                .map(|a| a.value.as_slice())
                .filter(|v| v.len() >= 4)
                .ok_or(-22)?;
            let scheduler = queue
                .attributes
                .get(&7)
                .and_then(|a| be_u16(&a.value))
                .ok_or(-22)?;
            let policy_entity = if scheduler & 0x8000 != 0 {
                (CLASS_TRAFFIC_SCHEDULER, scheduler)
            } else {
                (CLASS_TCONT, be_u16(related).ok_or(-22)?)
            };
            let wrr = self
                .entities
                .get(&policy_entity)
                .and_then(|e| e.attributes.get(&3))
                .and_then(|a| a.value.first())
                .copied()
                .ok_or(-22)?
                == 2;
            let value = if wrr {
                u16::from(
                    queue
                        .attributes
                        .get(&8)
                        .and_then(|a| a.value.first())
                        .copied()
                        .ok_or(-22)?,
                )
            } else {
                related.get(2..).and_then(be_u16).ok_or(-22)?
            };
            Ok((wrr, value))
        };
        let owner = |id| -> Result<u16, i32> {
            let queue = self.entities.get(&(CLASS_PRIORITY_QUEUE, id)).ok_or(-22)?;
            let related = queue
                .attributes
                .get(&6)
                .map(|a| a.value.as_slice())
                .ok_or(-22)?;
            let port = be_u16(related).ok_or(-22)?;
            let scheduler_id = queue
                .attributes
                .get(&7)
                .and_then(|a| be_u16(&a.value))
                .ok_or(-22)?;
            if let Some(scheduler) = self.entities.get(&(CLASS_TRAFFIC_SCHEDULER, scheduler_id)) {
                if scheduler.attributes.get(&3).and_then(|a| a.value.first()).copied() == Some(2) {
                    return scheduler
                        .attributes
                        .get(&1)
                        .and_then(|a| be_u16(&a.value))
                        .ok_or(-22);
                }
            }
            Ok(port)
        };
        // A live queue Set updates every flow using that queue. A later CTP Set
        // establishes its own T-CONT again, as in the original cfgGemFlow path.
        for (_, (queue, port)) in &mut self.gem_queue_bindings {
            if (request.class_id == CLASS_PRIORITY_QUEUE && request.entity_id == *queue)
                || (request.class_id == CLASS_TRAFFIC_SCHEDULER
                    && self.entities.get(&(CLASS_PRIORITY_QUEUE, *queue))
                        .and_then(|entity| entity.attributes.get(&7))
                        .map(|attribute| attribute.value.as_slice() == request.entity_id.to_be_bytes())
                        .unwrap_or(false)) {
                *port = owner(*queue)?;
            }
        }
        let mut desired = BTreeMap::new();
        for path in self.provisioning_snapshot().data_paths {
            if path.multicast || path.pbit_mask == 0 { continue; }
            if let Some((&(_, id), ctp)) = self.entities.iter().find(|(&(class, _), entity)|
                class == CLASS_GEM_PORT_NETWORK_CTP
                    && entity.attributes.get(&1).and_then(|a| be_u16(&a.value)) == Some(path.gem_id)) {
                let requested = ctp
                    .attributes
                    .get(&4)
                    .and_then(|a| be_u16(&a.value))
                    .ok_or(-22)?;
                let port = ctp
                    .attributes
                    .get(&2)
                    .and_then(|a| be_u16(&a.value))
                    .ok_or(-22)?;
                desired.insert(id, (requested, port));
            }
        }
        self.gem_queue_bindings.retain(|id, _| desired.contains_key(id));
        for (id, (requested, port)) in desired {
            if self.gem_queue_bindings.contains_key(&id)
                && !(request.class_id == CLASS_GEM_PORT_NETWORK_CTP && request.entity_id == id) {
                continue;
            }
            let queue = if owner(requested)? == port { requested } else {
                // Original fallback requires the same policy and SP priority or WRR weight.
                let requested_scheduling = scheduling(requested)?;
                self.configured_priority_queues.iter().copied()
                    .find(|&queue| owner(queue) == Ok(port)
                        && scheduling(queue) == Ok(requested_scheduling)).unwrap_or(requested)
            };
            self.gem_queue_bindings.insert(id, (queue, port));
            self.configured_priority_queues.insert(queue);
        }
        // The last GEM reference releases its queue from the active hardware set.
        for queue in previous_queues {
            if !self.gem_queue_bindings.values().any(|&(current, _)| current == queue) {
                self.configured_priority_queues.remove(&queue);
            }
        }
        Ok(())
    }

    /// Export OMCI entities that determine GEM classification in MIB wire byte order.
    pub fn data_path_graph(&self) -> DataPathGraph {
        const GRAPH_CLASSES: [u16; 13] = [
            CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
            CLASS_VLAN_TAGGING_FILTER,
            CLASS_IEEE_8021P_MAPPER,
            CLASS_EXTENDED_VLAN_TAGGING,
            CLASS_GEM_INTERWORKING_TP,
            CLASS_MULTICAST_GEM_INTERWORKING_TP,
            CLASS_MULTICAST_OPERATIONS_PROFILE,
            CLASS_MULTICAST_SUBSCRIBER_CONFIG,
            CLASS_GEM_PORT_NETWORK_CTP,
            CLASS_TRAFFIC_DESCRIPTOR,
            CLASS_PRIORITY_QUEUE,
            CLASS_TRAFFIC_SCHEDULER,
            CLASS_TCONT,
        ];

        let mut graph = DataPathGraph {
            configured_queues: self.configured_priority_queues.clone(),
            gem_queue_bindings: self.gem_queue_bindings.clone(),
            entities: Vec::new(),
        };
        for (&(class_id, entity_id), entity) in &self.entities {
            if !GRAPH_CLASSES.contains(&class_id) {
                continue;
            }
            let mut attributes = Vec::with_capacity(entity.attributes.len());
            for (&index, attribute) in &entity.attributes {
                attributes.push(DataPathAttribute {
                    index,
                    value: attribute.value.clone(),
                });
            }
            graph.entities.push(DataPathEntity {
                class_id,
                entity_id,
                attributes,
            });
        }
        graph
    }
}

fn be_u16(value: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*value.first()?, *value.get(1)?]))
}

fn omci_text(value: &[u8]) -> String {
    let end = value
        .iter()
        .position(|byte| *byte == 0 || *byte == 0xff)
        .unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).trim_end().to_owned()
}

fn valid_extended_vlan_row(row: &[u8]) -> bool {
    if row.len() != 16 { return false; }
    if row[8..].iter().all(|byte| *byte == 0xff) { return true; }
    let word = |offset| u32::from_be_bytes([row[offset], row[offset + 1], row[offset + 2], row[offset + 3]]);
    let input = if row[4] >> 4 == 15 { 0 } else if row[0] >> 4 == 15 { 1 } else { 2 };
    if input == 0 && row[0] >> 4 != 15 { return false; }
    if word(4) & 15 > 5 || (word(4) >> 4) & 255 > 2 { return false; }
    for i in 0..input {
        let filter = word(if input == 1 { 4 } else { i * 4 });
        let priority = filter >> 28;
        let vid = (filter >> 15) & 8191;
        let tpid = (filter >> 12) & 7;
        if (priority > 8 && priority != 14) || vid == 4095 || vid > 4096 || (tpid != 0 && tpid < 4) { return false; }
    }
    let remove = row[8] >> 6;
    if remove == 3 { return true; }
    if remove as usize > input || (row[9] & 15 != 15 && row[13] & 15 == 15) { return false; }
    for offset in [8, 12] {
        let treatment = word(offset);
        let priority = (treatment >> 16) & 15;
        if priority == 15 { continue; }
        let vid = (treatment >> 3) & 8191;
        let tpid = treatment & 7;
        if priority > 10 || vid == 4095 || vid > 4097 || tpid == 5
            || (input == 0 && (priority == 8 || vid == 4096 || tpid == 0 || tpid == 2))
            || (input < 2 && (priority == 9 || vid == 4097 || tpid == 1 || tpid == 3)) { return false; }
    }
    true
}

fn collect_extended_vlan_ids(row: &[u8], output: &mut BTreeSet<u16>) {
    if row.len() != 16 {
        return;
    }
    for offset in [0usize, 4, 8, 12] {
        let word = u32::from_be_bytes([
            row[offset],
            row[offset + 1],
            row[offset + 2],
            row[offset + 3],
        ]);
        let vid = ((word >> 3) & 0x1fff) as u16;
        // Filter fields place VID in bits 27..15; treatment fields use bits 15..3.
        // Values 4096 and 4097 encode copy and don't-care operations.
        let vid = if offset < 8 {
            ((word >> 15) & 0x1fff) as u16
        } else {
            vid
        };
        if (1..=4094).contains(&vid) {
            output.insert(vid);
        }
    }
}

fn collect_multicast_acl_vlan_id(row: &[u8], output: &mut BTreeSet<u16>) {
    if row.len() != 24 {
        return;
    }
    /*
     * G.988 Class 309 static and dynamic ACL rows carry the two-byte VLAN TCI
     * at offset 4. The low 12 bits contain VID, with 0 and 4095 as reserved values.
     */
    let vlan_id = u16::from_be_bytes([row[4], row[5]]) & 0x0fff;
    if (1..=4094).contains(&vlan_id) {
        output.insert(vlan_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::*;

    impl Default for IdentityConfig {
        fn default() -> Self {
            Self {
                omcc_version: 0xb0,
                disable_enhanced_security: false,
                vendor_id: b"TEST".to_vec(),
                equipment_id: Vec::new(),
                hardware_version: Vec::new(),
                software_version: Vec::new(),
                loid: Vec::new(),
                loid_password: Vec::new(),
                operator_id: Vec::new(),
                serial_number: b"TEST1234".to_vec(),
                psk: None,
            }
        }
    }

    fn empty_mib() -> Mib {
        Mib {
            entities: BTreeMap::new(),
            autonomous_defaults: BTreeMap::new(),
            known_classes: BTreeSet::new(),
            olt_created: BTreeSet::new(),
            configured_priority_queues: BTreeSet::new(),
            gem_queue_bindings: BTreeMap::new(),
            dynamic_classes: BTreeSet::new(),
            table_snapshot: None,
            upload_snapshot: Vec::new(),
            onu_serial: [0; 8],
            pending_master_session_key: None,
            attribute_value_changes: Vec::new(),
            test_results: Vec::new(),
            transceiver: None,
            enhanced_security: true,
            psk: Some([1; 16]),
        }
    }

    #[test]
    fn format_debug_dump_redacts_credentials_and_security_material() {
        let identity = IdentityConfig {
            loid: b"loid-secret-0123456789".to_vec(),
            loid_password: b"pwd-secret!!".to_vec(),
            ..IdentityConfig::default()
        };
        let mut mib = Mib::from_identity(&identity);
        assert_eq!(
            mib.entities[&(CLASS_CTC_LOID_AUTH, 0)].attributes[&2].value.len(),
            24
        );
        assert_eq!(
            mib.entities[&(CLASS_CTC_LOID_AUTH, 0)].attributes[&3].value.len(),
            12
        );

        let security = mib
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .expect("enhanced security entity");
        // Attribute 1 is not secret and must still be visible in the dump.
        security.attributes.get_mut(&1).unwrap().value = vec![0x11; 16];
        let sensitive_rows = [(2u8, 17usize), (5, 16), (6, 16), (7, 17), (10, 16), (11, 18)];
        for (index, row_len) in sensitive_rows {
            let attr = security
                .attributes
                .get_mut(&index)
                .unwrap_or_else(|| panic!("security attribute {index}"));
            attr.value = vec![0xde, 0xad];
            attr.table_rows.insert(vec![0x91], vec![0xca; row_len]);
        }

        let dump = mib.format_debug_dump();
        assert!(dump.starts_with("# pon-omcid MIB dump ("));
        assert!(dump.contains("class 256 entity 0x0000"));
        assert!(dump.contains("  attr 10: [redacted len=24]"));
        assert!(dump.contains("  attr 11: [redacted len=12]"));
        assert!(dump.contains("class 65530 entity 0x0000"));
        assert!(dump.contains("  attr 2: [redacted len=24]"));
        assert!(dump.contains("  attr 3: [redacted len=12]"));
        assert!(dump.contains("  attr 4: 00"));
        assert!(dump.contains("class 332 entity 0x0000"));
        assert!(dump.contains("  attr 1: 11111111111111111111111111111111"));
        for (index, row_len) in sensitive_rows {
            assert!(dump.contains(&format!("  attr {index}: [redacted len=2]")));
            assert!(dump.contains(&format!(
                "    row #0: [redacted len={row_len}] (key len=1)"
            )));
        }
        // Raw LOID/password bytes ("loid", "pwd-") and key material (de ad / ca ca)
        // must never appear in the dump.
        assert!(!dump.contains("6c6f6964"), "dump:\n{dump}");
        assert!(!dump.contains("7077642d"), "dump:\n{dump}");
        assert!(!dump.contains("dead"));
        assert!(!dump.contains("caca"));
    }

    #[test]
    fn create_schema_preserves_wire_offsets_and_access() {
        let payload = (0u8..32).collect::<Vec<_>>();
        let bridge = Mib::dynamic_entity(CLASS_MAC_BRIDGE_SERVICE_PROFILE, &payload).unwrap();
        assert_eq!(bridge.attributes[&4].value, payload[3..5]);
        assert!(bridge.attributes[&4].writable);

        let gem = Mib::dynamic_entity(CLASS_GEM_PORT_NETWORK_CTP, &payload).unwrap();
        assert_eq!(gem.attributes[&9].value, payload[11..13]);
        assert!(!gem.attributes[&8].writable);

        let descriptor = Mib::dynamic_entity(CLASS_TRAFFIC_DESCRIPTOR, &payload).unwrap();
        assert_eq!(descriptor.attributes[&8].value, payload[19..20]);
        assert!(!descriptor.attributes[&8].writable);
    }

    #[test]
    fn create_schema_requires_its_complete_payload() {
        for definition in schema::MANAGED_ENTITIES
            .iter()
            .filter(|definition| definition.origin == ManagedEntityOrigin::Olt)
        {
            let length = definition
                .attributes
                .iter()
                .filter_map(|attribute| match (attribute.create, attribute.kind) {
                    (CreateSource::Required { offset }, AttributeKind::Scalar { length }) => {
                        Some(offset + length)
                    }
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            assert!(Mib::dynamic_entity(definition.class_id, &vec![0; length]).is_some());
            if length > 0 {
                assert!(Mib::dynamic_entity(definition.class_id, &vec![0; length - 1]).is_none());
            }
        }
    }

    #[test]
    fn pm_schema_keeps_threshold_state_and_runtime_counters_separate() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let payload = 0x1234u16.to_be_bytes();
        let create = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_ETHERNET_PM_HISTORY_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &payload,
            content: &payload,
        };

        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
        let entity = &mib.entities[&(CLASS_ETHERNET_PM_HISTORY_DATA, 1)];
        assert_eq!(entity.attributes[&2].value, payload);
        assert_eq!(entity.attributes[&3].value, vec![0; 4]);
        assert!(!entity.attributes[&3].writable);
        assert!(!entity.attributes[&3].upload);
    }

    #[test]
    fn duplicate_create_is_idempotent_when_the_instance_matches() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let payload = 0x1234u16.to_be_bytes();
        let create = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_ETHERNET_PM_HISTORY_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &payload,
            content: &payload,
        };

        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));

        let changed_payload = 0x5678u16.to_be_bytes();
        let changed = Request {
            payload: &changed_payload,
            content: &changed_payload,
            ..create
        };
        assert_eq!(
            mib.dispatch(&changed).result(),
            Some(RESULT_INSTANCE_EXISTS)
        );
        assert_eq!(
            mib.entities[&(CLASS_ETHERNET_PM_HISTORY_DATA, 1)].attributes[&2].value,
            payload
        );
    }

    #[test]
    fn compatibility_profile_disables_enhanced_security() {
        let identity = IdentityConfig {
            omcc_version: 0x86,
            disable_enhanced_security: true,
            ..IdentityConfig::default()
        };
        let mut mib = Mib::from_identity(&identity);

        assert_eq!(
            mib.entities[&(CLASS_ONU2_G, 0)].attributes[&2].value,
            [0x86]
        );
        assert!(!mib
            .entities
            .contains_key(&(CLASS_ENHANCED_SECURITY_CONTROL, 0)));
        assert!(!mib.entities[&(CLASS_OMCI, 0)].attributes[&1]
            .table_rows
            .contains_key(&CLASS_ENHANCED_SECURITY_CONTROL.to_be_bytes().to_vec()));

        let content = [1u8];
        let set = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: 0x8000,
            payload: &content,
            content: &content,
        };
        assert_eq!(mib.dispatch(&set).result(), Some(RESULT_UNKNOWN_ME));
    }

    #[test]
    fn huawei_pm_creates_are_accepted() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        /* Payloads captured from a Huawei XGS-PON OLT: PPTP 1 downstream control block and threshold data 4. */
        let mut control_block = [0u8; 32];
        control_block[..12].copy_from_slice(&[0, 0x0b, 0, 0x0b, 0, 0x01, 0, 0, 0, 0, 0, 0x02]);
        let mut threshold = [0u8; 32];
        threshold[1] = 0x04;

        let class_rows = &mib.entities[&(CLASS_OMCI, 0)].attributes[&1].table_rows;
        assert!(
            class_rows.contains_key(&CLASS_MAC_BRIDGE_PORT_PM_HISTORY_DATA.to_be_bytes().to_vec())
        );
        assert!(class_rows.contains_key(&CLASS_ETHERNET_FRAME_EXTENDED_PM.to_be_bytes().to_vec()));
        assert!(!class_rows.contains_key(&CLASS_VENDOR_351.to_be_bytes().to_vec()));

        for (class_id, payload) in [
            (CLASS_ETHERNET_FRAME_EXTENDED_PM, &control_block),
            (CLASS_MAC_BRIDGE_PORT_PM_HISTORY_DATA, &threshold),
            (CLASS_VENDOR_351, &threshold),
        ] {
            let create = Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x44,
                action: ACTION_CREATE,
                class_id,
                entity_id: 2,
                attribute_mask: 0,
                payload,
                content: payload,
            };
            assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
            let get = Request {
                message_type: 0x49,
                action: ACTION_GET,
                attribute_mask: 0xc000,
                ..create
            };
            assert_eq!(mib.dispatch(&get).result(), Some(RESULT_SUCCESS));
            let delete = Request {
                message_type: 0x46,
                action: ACTION_DELETE,
                ..create
            };
            assert_eq!(mib.dispatch(&delete).result(), Some(RESULT_SUCCESS));
        }

        let entity = entity_from_definition(CLASS_ETHERNET_FRAME_EXTENDED_PM, Some(&control_block))
            .expect("extended PM schema is registered");
        assert_eq!(entity.attributes[&2].value, control_block[..16]);
        assert!(!entity.attributes[&16].upload);
    }

    #[test]
    fn enhanced_security_accepts_broadcast_key_rows() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let set = |mib: &mut Mib, row: &[u8]| {
            mib.dispatch(&Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x48,
                action: ACTION_SET,
                class_id: CLASS_ENHANCED_SECURITY_CONTROL,
                entity_id: 0,
                attribute_mask: 0x0020,
                payload: row,
                content: row,
            })
            .result()
        };
        let rows = |mib: &Mib| {
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&11]
                .table_rows
                .len()
        };

        /* Key indexes 1 and 2, fragment 0, as distributed by a Huawei XGS-PON OLT. */
        let mut key1 = vec![0x00, 0x40];
        key1.extend_from_slice(&[0x50; 16]);
        let mut key2 = vec![0x00, 0x80];
        key2.extend_from_slice(&[0xf5; 16]);
        assert_eq!(set(&mut mib, &key1), Some(RESULT_SUCCESS));
        assert_eq!(set(&mut mib, &key2), Some(RESULT_SUCCESS));
        assert_eq!(rows(&mib), 2);
        let snapshot = mib.provisioning_snapshot();
        assert!(snapshot.enhanced_security);
        assert_eq!(
            snapshot
                .broadcast_key_indexes
                .into_iter()
                .collect::<Vec<_>>(),
            [1, 2]
        );

        let mut clear_row = vec![0x01, 0x40];
        clear_row.extend_from_slice(&[0; 16]);
        assert_eq!(set(&mut mib, &clear_row), Some(RESULT_SUCCESS));
        assert_eq!(rows(&mib), 1);

        let mut clear_table = vec![0x02, 0x00];
        clear_table.extend_from_slice(&[0; 16]);
        assert_eq!(set(&mut mib, &clear_table), Some(RESULT_SUCCESS));
        assert_eq!(rows(&mib), 0);

        let mut reserved = vec![0x03, 0x40];
        reserved.extend_from_slice(&[0; 16]);
        assert_eq!(set(&mut mib, &reserved), Some(RESULT_ATTRIBUTE_FAILED));
    }

    #[test]
    fn omci_capability_table_tracks_the_registered_schema() {
        let mib = Mib::from_identity(&IdentityConfig::default());
        let entity = &mib.entities[&(CLASS_OMCI, 0)];
        let class_rows = &entity.attributes[&1].table_rows;
        let message_rows = &entity.attributes[&2].table_rows;

        for class_id in [
            CLASS_ETHERNET_PM_HISTORY_DATA,
            CLASS_GEM_PORT_PM_HISTORY_DATA,
            CLASS_FEC_PM_HISTORY_DATA,
            CLASS_THRESHOLD_DATA_1,
            CLASS_THRESHOLD_DATA_2,
        ] {
            assert!(class_rows.contains_key(&class_id.to_be_bytes().to_vec()));
        }
        assert!(message_rows.contains_key(&vec![ACTION_GET_CURRENT_DATA]));
        assert!(message_rows.contains_key(&vec![ACTION_TEST]));
    }

    #[test]
    fn multicast_iwtp_uses_downstream_gem_and_bridge_vlan() {
        let mut mib = empty_mib();

        /* The Class 281 reference assigns multicast type to its downstream GEM. */
        mib.insert(
            CLASS_GEM_PORT_NETWORK_CTP,
            0x120,
            ManagedEntity::default()
                .read_write(1, 4000u16.to_be_bytes().to_vec())
                .read_write(2, 0xffffu16.to_be_bytes().to_vec())
                .read_write(3, vec![2]),
        );
        mib.insert(
            CLASS_MULTICAST_GEM_INTERWORKING_TP,
            0x220,
            ManagedEntity::default().read_write(1, 0x120u16.to_be_bytes().to_vec()),
        );
        mib.insert(
            CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
            0x320,
            ManagedEntity::default()
                .read_write(1, 1u16.to_be_bytes().to_vec())
                .read_write(3, vec![6])
                .read_write(4, 0x220u16.to_be_bytes().to_vec()),
        );
        let mut vlan_list = vec![0; 24];
        vlan_list[..2].copy_from_slice(&85u16.to_be_bytes());
        mib.insert(
            CLASS_VLAN_TAGGING_FILTER,
            0x320,
            ManagedEntity::default()
                .read_write(1, vlan_list)
                .read_write(2, vec![0x03])
                .read_write(3, vec![1]),
        );

        assert_eq!(
            mib.provisioning_snapshot().data_paths,
            vec![DataPathCandidate {
                alloc_id: u16::MAX,
                gem_id: 4000,
                vlan_id: 85,
                pbit_mask: u8::MAX,
                downstream_pbits: u8::MAX,
                multicast: true,
                vlan_profiles: [None; 5],
                vlan_exclude: 0,
                unmarked_mode: 0,
                default_priority: 0,
                mapper_dscp: [0; 24],
            }, DataPathCandidate {
                alloc_id: u16::MAX,
                gem_id: 4000,
                vlan_id: DATA_PATH_VLAN_UNTAGGED,
                pbit_mask: u8::MAX,
                downstream_pbits: u8::MAX,
                multicast: true,
                vlan_profiles: [None; 5],
                vlan_exclude: 0,
                unmarked_mode: 0,
                default_priority: 0,
                mapper_dscp: [0; 24],
            }]
        );
        let snapshot = mib.provisioning_snapshot();
        assert!(snapshot.vlan_ids.is_empty());
        assert_eq!(snapshot.multicast_vlan_ids, BTreeSet::from([85]));
    }

    #[test]
    fn subscriber_profile_reports_igmp_upstream_vlan() {
        let mut mib = empty_mib();
        let mut profile_payload = vec![0; 26];

        /* Class 309 attribute 4 starts at offset 3 and attribute 5 follows it. */
        profile_payload[3..5].copy_from_slice(&85u16.to_be_bytes());
        profile_payload[5] = 1; // add TCI
        mib.insert(
            CLASS_MULTICAST_OPERATIONS_PROFILE,
            0x400,
            Mib::dynamic_entity(CLASS_MULTICAST_OPERATIONS_PROFILE, &profile_payload)
                .expect("valid multicast profile"),
        );

        let mut subscriber_payload = vec![0; 10];
        subscriber_payload[1..3].copy_from_slice(&0x400u16.to_be_bytes());
        mib.insert(
            CLASS_MULTICAST_SUBSCRIBER_CONFIG,
            0x100,
            Mib::dynamic_entity(CLASS_MULTICAST_SUBSCRIBER_CONFIG, &subscriber_payload)
                .expect("valid subscriber config"),
        );

        let snapshot = mib.provisioning_snapshot();
        assert_eq!(snapshot.igmp_upstream_vlan_ids, BTreeSet::from([85]));
        assert_eq!(snapshot.igmp_upstream_tag_controls, BTreeSet::from([1]));
    }

    #[test]
    fn subscriber_profile_reports_multicast_acl_vlan() {
        let mut mib = empty_mib();
        let profile_payload = vec![0; 26];
        let mut profile = Mib::dynamic_entity(CLASS_MULTICAST_OPERATIONS_PROFILE, &profile_payload)
            .expect("valid multicast profile");
        let mut acl = vec![0; 24];

        /* Class 309 attribute 7 carries GEM 0xfffe, VLAN 80, and the multicast address range. */
        acl[0..2].copy_from_slice(&0x5388u16.to_be_bytes());
        acl[2..4].copy_from_slice(&0xfffeu16.to_be_bytes());
        acl[4..6].copy_from_slice(&80u16.to_be_bytes());
        acl[10..14].copy_from_slice(&[224, 0, 1, 0]);
        acl[14..18].copy_from_slice(&[239, 255, 255, 255]);
        profile
            .attributes
            .get_mut(&7)
            .expect("static ACL table")
            .table_rows
            .insert(acl[..8].to_vec(), acl);
        mib.insert(CLASS_MULTICAST_OPERATIONS_PROFILE, 5, profile);

        let mut subscriber_payload = vec![0; 10];
        subscriber_payload[1..3].copy_from_slice(&5u16.to_be_bytes());
        mib.insert(
            CLASS_MULTICAST_SUBSCRIBER_CONFIG,
            5,
            Mib::dynamic_entity(CLASS_MULTICAST_SUBSCRIBER_CONFIG, &subscriber_payload)
                .expect("valid subscriber config"),
        );

        assert_eq!(
            mib.provisioning_snapshot().multicast_vlan_ids,
            BTreeSet::from([80])
        );
    }

    #[test]
    fn bridge_port_create_provides_filter_preassign_instance() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let bridge_port_payload = [0u8; 14];
        let create = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &bridge_port_payload,
            content: &bridge_port_payload,
        };

        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
        let filter = (CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA, 1);
        assert!(mib.entities.contains_key(&filter));

        let value = [1u8];
        let set = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 2,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: filter.0,
            entity_id: filter.1,
            attribute_mask: 0x8000,
            payload: &value,
            content: &value,
        };

        assert_eq!(mib.dispatch(&set).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.entities[&filter].attributes[&1].value, value);
    }

    #[test]
    fn baseline_get_and_get_next_paginates_tables_exceeding_baseline_capacity() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let payload = [0u8, 0, 0];
        let create = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_EXTENDED_VLAN_TAGGING,
            entity_id: 1,
            attribute_mask: 0,
            payload: &payload,
            content: &payload,
        };
        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));

        /* Class 171 attr 6 ships 3 default rows (48 B > 29 B baseline capacity);
         * adding 2 more rows gives 80 B across 3 Baseline Get-Next frames. */
        let table = mib
            .entities
            .get_mut(&(CLASS_EXTENDED_VLAN_TAGGING, 1))
            .unwrap()
            .attributes
            .get_mut(&6)
            .unwrap();
        for key in [1u8, 2] {
            let mut row = [0u8; 16];
            row[0] = key;
            row[15] = 0xa0 + key;
            table.table_rows.insert(vec![key], row.to_vec());
        }
        let expected_bytes: Vec<u8> = table
            .table_rows
            .values()
            .flat_map(|row| row.iter().copied())
            .collect();
        assert!(expected_bytes.len() > 29);

        let empty: [u8; 0] = [];
        let get = Request {
            encoding: crate::protocol::Encoding::Baseline,
            tci: 1,
            message_type: ACTION_GET,
            action: ACTION_GET,
            class_id: CLASS_EXTENDED_VLAN_TAGGING,
            entity_id: 1,
            attribute_mask: attribute_bit(6).unwrap(),
            payload: &empty,
            content: &empty,
        };
        let get_resp = mib.dispatch(&get);
        assert_eq!(get_resp.result(), Some(RESULT_SUCCESS));
        let get_frame = get_resp.as_bytes();
        assert_eq!(get_frame.len(), 44);
        /* Baseline Get response: bytes 11..15 carry big-endian u32 table length */
        let reported_len = u32::from_be_bytes([
            get_frame[11],
            get_frame[12],
            get_frame[13],
            get_frame[14],
        ]) as usize;
        assert_eq!(reported_len, expected_bytes.len());

        let mut reassembled = Vec::new();
        let mut seq = 0u16;
        while reassembled.len() < reported_len {
            let seq_bytes = seq.to_be_bytes();
            let get_next = Request {
                encoding: crate::protocol::Encoding::Baseline,
                tci: seq + 2,
                message_type: ACTION_GET_NEXT,
                action: ACTION_GET_NEXT,
                class_id: CLASS_EXTENDED_VLAN_TAGGING,
                entity_id: 1,
                attribute_mask: attribute_bit(6).unwrap(),
                payload: &seq_bytes,
                content: &seq_bytes,
            };
            let gn_resp = mib.dispatch(&get_next);
            assert_eq!(gn_resp.result(), Some(RESULT_SUCCESS));
            let gn_frame = gn_resp.as_bytes();
            assert_eq!(gn_frame.len(), 44);
            let take = (reported_len - reassembled.len()).min(29);
            reassembled.extend_from_slice(&gn_frame[11..11 + take]);
            seq += 1;
        }
        assert_eq!(reassembled, expected_bytes);

        /* Also verify mandatory Class 287 (OMCI) attr 1 ME Type Table (> 25 B) succeeds on Baseline */
        let get_omci = Request {
            encoding: crate::protocol::Encoding::Baseline,
            tci: 99,
            message_type: ACTION_GET,
            action: ACTION_GET,
            class_id: CLASS_OMCI,
            entity_id: 0,
            attribute_mask: attribute_bit(1).unwrap(),
            payload: &empty,
            content: &empty,
        };
        assert_eq!(mib.dispatch(&get_omci).result(), Some(RESULT_SUCCESS));
    }

    #[test]
    fn get_next_without_sequence_reports_parameter_error() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        mib.table_snapshot = Some(TableSnapshot {
            class_id: CLASS_EXTENDED_VLAN_TAGGING,
            entity_id: 1,
            attribute_mask: 0x0002,
            bytes: vec![1, 2, 3],
        });
        let empty: [u8; 0] = [];
        let request = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 1,
            message_type: ACTION_GET_NEXT,
            action: ACTION_GET_NEXT,
            class_id: CLASS_EXTENDED_VLAN_TAGGING,
            entity_id: 1,
            attribute_mask: 0x0002,
            payload: &empty,
            content: &empty,
        };
        assert_eq!(mib.dispatch(&request).result(), Some(RESULT_PARAMETER_ERROR));
    }

    #[test]
    fn get_next_on_empty_table_rejects_nonzero_sequence_without_panicking() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        mib.table_snapshot = Some(TableSnapshot {
            class_id: CLASS_EXTENDED_VLAN_TAGGING,
            entity_id: 1,
            attribute_mask: 0x0002,
            bytes: Vec::new(),
        });
        let seq1 = 1u16.to_be_bytes();
        let req1 = Request {
            encoding: crate::protocol::Encoding::Baseline,
            tci: 1,
            message_type: ACTION_GET_NEXT,
            action: ACTION_GET_NEXT,
            class_id: CLASS_EXTENDED_VLAN_TAGGING,
            entity_id: 1,
            attribute_mask: 0x0002,
            payload: &seq1,
            content: &seq1,
        };
        assert_eq!(mib.dispatch(&req1).result(), Some(RESULT_PARAMETER_ERROR));

        let seq0 = 0u16.to_be_bytes();
        let req0 = Request {
            payload: &seq0,
            content: &seq0,
            ..req1
        };
        assert_eq!(mib.dispatch(&req0).result(), Some(RESULT_SUCCESS));
    }

    #[test]
    fn enhanced_security_step2_verifies_cmac_and_sets_msk() {
        let psk = [0x33u8; 16];
        let mut identity = IdentityConfig::default();
        identity.psk = Some(psk);
        let mut mib = Mib::from_identity(&identity);

        let olt_challenges = [[0x55u8; 16], [0x66u8; 16], [0x77u8; 16]];
        let set_olt = Request {
            encoding: crate::protocol::Encoding::Baseline,
            tci: 1,
            message_type: ACTION_SET,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: attribute_bit(2).unwrap(),
            payload: &[],
            content: &[],
        };
        for (idx, challenge) in olt_challenges.iter().enumerate() {
            let mut row = vec![(idx + 1) as u8];
            row.extend_from_slice(challenge);
            let frame = Request {
                payload: &row,
                content: &row,
                ..set_olt
            };
            assert_eq!(mib.dispatch(&frame).result(), Some(RESULT_SUCCESS));
        }

        let one = [1u8];
        let trigger1 = Request {
            attribute_mask: attribute_bit(3).unwrap(),
            payload: &one,
            content: &one,
            ..set_olt
        };
        assert_eq!(mib.dispatch(&trigger1).result(), Some(RESULT_SUCCESS));
        let onu_challenges = mib.enhanced_security_challenges(5, false).unwrap();
        assert_eq!(onu_challenges.len(), ENHANCED_SECURITY_ONU_CHALLENGE_ROWS);
        let expected_onu_res = security::authentication_result(
            &psk,
            &olt_challenges,
            &onu_challenges,
            &[0; 8],
            true,
        )
        .unwrap();
        assert_eq!(
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&6].table_rows[&vec![1]],
            expected_onu_res
        );
        let expected_tag = security::authentication_result(
            &psk,
            &olt_challenges,
            &onu_challenges,
            &mib.onu_serial,
            false,
        )
        .unwrap();

        // Wrong tag -> state 4, no MSK.
        let mut bad_row = vec![1u8];
        bad_row.extend_from_slice(&expected_tag);
        bad_row[16] ^= 0x01;
        let set_bad = Request {
            attribute_mask: attribute_bit(7).unwrap(),
            payload: &bad_row,
            content: &bad_row,
            ..set_olt
        };
        assert_eq!(mib.dispatch(&set_bad).result(), Some(RESULT_SUCCESS));
        let trigger2 = Request {
            attribute_mask: attribute_bit(8).unwrap(),
            payload: &one,
            content: &one,
            ..set_olt
        };
        assert_eq!(mib.dispatch(&trigger2).result(), Some(RESULT_SUCCESS));
        assert!(mib.take_pending_master_session_key().is_none());
        assert_eq!(
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&9].value[0],
            4
        );

        // Correct tag -> pending MSK set.
        let mut good_row = vec![1u8];
        good_row.extend_from_slice(&expected_tag);
        let set_good = Request {
            attribute_mask: attribute_bit(7).unwrap(),
            payload: &good_row,
            content: &good_row,
            ..set_olt
        };
        assert_eq!(mib.dispatch(&set_good).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.dispatch(&trigger2).result(), Some(RESULT_SUCCESS));
        assert!(mib.take_pending_master_session_key().is_some());
    }

    #[test]
    fn enhanced_security_defaults_to_zero_psk_when_unconfigured() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let zero_psk = [0u8; 16];
        let one = [1u8];

        // Step 1 without prior attr 2 still succeeds (no RESULT_ATTRIBUTE_FAILED = 9).
        let bare_trigger1 = Request {
            encoding: crate::protocol::Encoding::Baseline,
            tci: 1,
            message_type: ACTION_SET,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: attribute_bit(3).unwrap(),
            payload: &one,
            content: &one,
        };
        assert_eq!(mib.dispatch(&bare_trigger1).result(), Some(RESULT_SUCCESS));
        assert_eq!(
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&5]
                .table_rows
                .len(),
            ENHANCED_SECURITY_ONU_CHALLENGE_ROWS
        );
        assert_eq!(
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&6].table_rows[&vec![1]],
            [0u8; 16]
        );
        let avcs = mib.take_attribute_value_changes();
        assert_eq!(avcs.len(), 2);
        assert_eq!(avcs[0].attribute_mask, attribute_bit(5).unwrap());
        assert_eq!(avcs[0].value, 48u32.to_be_bytes());
        assert_eq!(avcs[1].attribute_mask, attribute_bit(6).unwrap());
        assert_eq!(avcs[1].value, 16u32.to_be_bytes());

        // Step 1 with OLT challenge and unset PSK returns 48B Attr 5 and all-zero 16B Attr 6
        // (matching Realtek OEM mib_EnhancedSecCtl.so), paginated across Baseline Get/Get-Next.
        let olt_challenge = [0x33u8; 16];
        let mut olt_row = vec![1u8];
        olt_row.extend_from_slice(&olt_challenge);
        let set_olt = Request {
            attribute_mask: attribute_bit(2).unwrap(),
            payload: &olt_row,
            content: &olt_row,
            ..bare_trigger1
        };
        assert_eq!(mib.dispatch(&set_olt).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.dispatch(&bare_trigger1).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.take_attribute_value_changes().len(), 2);

        let onu_challenges = mib.enhanced_security_challenges(5, false).unwrap();
        assert_eq!(onu_challenges.len(), ENHANCED_SECURITY_ONU_CHALLENGE_ROWS);
        assert_eq!(
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&6].table_rows[&vec![1]],
            [0u8; 16]
        );

        let empty: [u8; 0] = [];
        let get_attr5 = Request {
            message_type: ACTION_GET,
            action: ACTION_GET,
            attribute_mask: attribute_bit(5).unwrap(),
            payload: &empty,
            content: &empty,
            ..bare_trigger1
        };
        let get_attr5_resp = mib.dispatch(&get_attr5);
        assert_eq!(get_attr5_resp.result(), Some(RESULT_SUCCESS));
        assert_eq!(&get_attr5_resp.as_bytes()[11..15], &48u32.to_be_bytes());

        let seq0 = 0u16.to_be_bytes();
        let seq1 = 1u16.to_be_bytes();
        let next0 = mib.dispatch(&Request {
            message_type: ACTION_GET_NEXT,
            action: ACTION_GET_NEXT,
            attribute_mask: attribute_bit(5).unwrap(),
            payload: &seq0,
            content: &seq0,
            ..bare_trigger1
        });
        let next1 = mib.dispatch(&Request {
            message_type: ACTION_GET_NEXT,
            action: ACTION_GET_NEXT,
            attribute_mask: attribute_bit(5).unwrap(),
            payload: &seq1,
            content: &seq1,
            ..bare_trigger1
        });
        assert_eq!(next0.result(), Some(RESULT_SUCCESS));
        assert_eq!(next1.result(), Some(RESULT_SUCCESS));
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&next0.as_bytes()[11..40]);
        reassembled.extend_from_slice(&next1.as_bytes()[11..30]);
        let expected_chal_bytes: Vec<u8> = onu_challenges.iter().flatten().copied().collect();
        assert_eq!(reassembled, expected_chal_bytes);

        // Explicit all-zero PSK matches unset PSK (Attr 6 remains 16 zero bytes).
        let mut zero_id = IdentityConfig::default();
        zero_id.psk = Some(zero_psk);
        let mut zero_mib = Mib::from_identity(&zero_id);
        assert_eq!(zero_mib.dispatch(&set_olt).result(), Some(RESULT_SUCCESS));
        assert_eq!(zero_mib.dispatch(&bare_trigger1).result(), Some(RESULT_SUCCESS));
        assert_eq!(
            zero_mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&6].table_rows[&vec![1]],
            [0u8; 16]
        );

        // Step 2 with mismatched OLT tag succeeds with state=4 and preserves MSK.
        let mut bad_row = vec![1u8];
        bad_row.extend_from_slice(&[0xaa; 16]);
        let set_bad = Request {
            attribute_mask: attribute_bit(7).unwrap(),
            payload: &bad_row,
            content: &bad_row,
            ..bare_trigger1
        };
        let trigger2 = Request {
            attribute_mask: attribute_bit(8).unwrap(),
            payload: &one,
            content: &one,
            ..bare_trigger1
        };
        assert_eq!(mib.dispatch(&set_bad).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.dispatch(&trigger2).result(), Some(RESULT_SUCCESS));
        assert!(mib.take_pending_master_session_key().is_none());
        assert_eq!(
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&9].value[0],
            4
        );

        // Step 2 with matching zero-PSK OLT tag installs derived MSK.
        let expected_olt_res = security::authentication_result(
            &zero_psk,
            &[olt_challenge],
            &onu_challenges,
            &mib.onu_serial,
            false,
        )
        .unwrap();
        let mut good_row = vec![1u8];
        good_row.extend_from_slice(&expected_olt_res);
        let set_good = Request {
            attribute_mask: attribute_bit(7).unwrap(),
            payload: &good_row,
            content: &good_row,
            ..bare_trigger1
        };
        assert_eq!(mib.dispatch(&set_good).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.dispatch(&trigger2).result(), Some(RESULT_SUCCESS));
        assert!(mib.take_pending_master_session_key().is_some());
    }

    #[test]
    fn onu2_g_and_ani_g_expose_consistent_g988_capabilities() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let pq_count = mib
            .entities
            .keys()
            .filter(|&&(class_id, _)| class_id == CLASS_PRIORITY_QUEUE)
            .count() as u16;
        assert_eq!(pq_count, UPSTREAM_PRIORITY_QUEUE_COUNT);
        assert_eq!(
            mib.entities[&(CLASS_ONU2_G, 0)].attributes[&6].value,
            pq_count.to_be_bytes()
        );
        assert_eq!(
            mib.entities[&(CLASS_ONU2_G, 0)].attributes[&11].value,
            ONU2_G_CONNECTIVITY_CAPABILITY.to_be_bytes()
        );

        let empty: [u8; 0] = [];
        let get_ani = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 10,
            message_type: ACTION_GET,
            action: ACTION_GET,
            class_id: CLASS_ANI_G,
            entity_id: 0x8001,
            attribute_mask: 0xffff,
            payload: &empty,
            content: &empty,
        };
        let resp = mib.dispatch(&get_ani);
        assert_eq!(resp.result(), Some(RESULT_SUCCESS));
        // 10B extended header + 7B GET response header + 21B ANI-G attrs 1..=16.
        assert_eq!(resp.as_bytes().len(), 10 + 7 + 21);
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&3].value, 48u16.to_be_bytes());
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&6].value, [5]);
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&7].value, [9]);
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&10].value, 0x8000u16.to_be_bytes());
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&11].value, [0xff]);
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&12].value, [0xff]);
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&13].value, 35_000u16.to_be_bytes());
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&14].value, 0x8000u16.to_be_bytes());
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&15].value, [0x81]);
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&16].value, [0x81]);

        let upload = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 11,
            message_type: ACTION_MIB_UPLOAD,
            action: ACTION_MIB_UPLOAD,
            class_id: CLASS_ONU_DATA,
            entity_id: 0,
            attribute_mask: 0,
            payload: &empty,
            content: &empty,
        };
        assert_eq!(mib.dispatch(&upload).as_bytes().len(), 12);
        let ani_records: Vec<_> = mib
            .upload_snapshot
            .iter()
            .filter(|rec| rec.class_id == CLASS_ANI_G)
            .collect();
        assert_eq!(ani_records.len(), 1);
        assert_eq!(ani_records[0].attribute_mask, 0xffff);
        assert_eq!(ani_records[0].values.len(), 21);
    }

    #[test]
    fn pm_runtime_counters_are_readable_via_get_and_get_current_data_without_uploading() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let threshold = 0x0004u16.to_be_bytes();
        let create = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 1,
            message_type: ACTION_CREATE,
            action: ACTION_CREATE,
            class_id: CLASS_ETHERNET_PM_HISTORY_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &threshold,
            content: &threshold,
        };
        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));

        let empty: [u8; 0] = [];
        for action in [ACTION_GET, ACTION_GET_CURRENT_DATA] {
            let req = Request {
                encoding: crate::protocol::Encoding::Extended,
                tci: 2,
                message_type: action,
                action,
                class_id: CLASS_ETHERNET_PM_HISTORY_DATA,
                entity_id: 1,
                attribute_mask: 0x3fff, // attrs 3..=16 (14 x 4B = 56B)
                payload: &empty,
                content: &empty,
            };
            let resp = mib.dispatch(&req);
            assert_eq!(resp.result(), Some(RESULT_SUCCESS));
            assert_eq!(resp.as_bytes().len(), 10 + 7 + 56);
        }

        let upload = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 3,
            message_type: ACTION_MIB_UPLOAD,
            action: ACTION_MIB_UPLOAD,
            class_id: CLASS_ONU_DATA,
            entity_id: 0,
            attribute_mask: 0,
            payload: &empty,
            content: &empty,
        };
        let _ = mib.dispatch(&upload);
        let pm_records: Vec<_> = mib
            .upload_snapshot
            .iter()
            .filter(|rec| rec.class_id == CLASS_ETHERNET_PM_HISTORY_DATA)
            .collect();
        assert_eq!(pm_records.len(), 1);
        assert_eq!(pm_records[0].attribute_mask, 0xc000);
    }

    #[test]
    fn create_accepts_gem_encryption_key_ring_and_optional_trailing_attributes() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());

        // 11B ME 268 (omits optional attr 9 DS TD ptr and attr 10 encryption key ring).
        let short_gem = [0x01, 0x00, 0x80, 0x00, 0x03, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00];
        let req_short = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 1,
            message_type: ACTION_CREATE,
            action: ACTION_CREATE,
            class_id: CLASS_GEM_PORT_NETWORK_CTP,
            entity_id: 0x100,
            attribute_mask: 0,
            payload: &short_gem,
            content: &short_gem,
        };
        assert_eq!(mib.dispatch(&req_short).result(), Some(RESULT_SUCCESS));
        assert_eq!(
            mib.entities[&(CLASS_GEM_PORT_NETWORK_CTP, 0x100)].attributes[&10].value,
            [0]
        );

        // 14B ME 268 with attr 10 = 1 (upstream/unicast encryption enabled at CREATE time).
        let mut enc_gem = [0u8; 14];
        enc_gem[..11].copy_from_slice(&short_gem);
        enc_gem[13] = 1;
        let req_enc = Request {
            entity_id: 0x101,
            payload: &enc_gem,
            content: &enc_gem,
            ..req_short
        };
        assert_eq!(mib.dispatch(&req_enc).result(), Some(RESULT_SUCCESS));
        assert_eq!(
            mib.entities[&(CLASS_GEM_PORT_NETWORK_CTP, 0x101)].attributes[&10].value,
            [1]
        );

        // Extended CREATEs omitting G.988 optional trailing Set-by-Create fields.
        for (class_id, entity_id, len) in [
            (CLASS_MAC_BRIDGE_SERVICE_PROFILE, 1, 12usize),
            (CLASS_MAC_BRIDGE_PORT_CONFIG_DATA, 1, 13usize),
            (CLASS_TRAFFIC_DESCRIPTOR, 1, 0usize),
            (CLASS_TRAFFIC_DESCRIPTOR, 2, 8usize),
            (CLASS_TRAFFIC_DESCRIPTOR, 3, 16usize),
            (CLASS_MULTICAST_OPERATIONS_PROFILE, 1, 10usize),
            (CLASS_MULTICAST_OPERATIONS_PROFILE, 2, 23usize),
            (CLASS_MULTICAST_SUBSCRIBER_CONFIG, 1, 3usize),
        ] {
            let payload = vec![0u8; len];
            let req = Request {
                encoding: crate::protocol::Encoding::Extended,
                tci: 2,
                message_type: ACTION_CREATE,
                action: ACTION_CREATE,
                class_id,
                entity_id,
                attribute_mask: 0,
                payload: &payload,
                content: &payload,
            };
            assert_eq!(mib.dispatch(&req).result(), Some(RESULT_SUCCESS));
        }

        // Huawei XG-PON OLT sends 8-byte Extended CREATE for ME 280 (CIR + PIR only).
        let td_payload = [0x00, 0x01, 0x86, 0xa0, 0x00, 0x0f, 0x42, 0x40];
        let td_req = Request {
            encoding: crate::protocol::Encoding::Extended,
            tci: 3,
            message_type: ACTION_CREATE,
            action: ACTION_CREATE,
            class_id: CLASS_TRAFFIC_DESCRIPTOR,
            entity_id: 4,
            attribute_mask: 0,
            payload: &td_payload,
            content: &td_payload,
        };
        assert_eq!(mib.dispatch(&td_req).result(), Some(RESULT_SUCCESS));
        let td = &mib.entities[&(CLASS_TRAFFIC_DESCRIPTOR, 4)];
        assert_eq!(td.attributes[&1].value, td_payload[0..4]);
        assert_eq!(td.attributes[&2].value, td_payload[4..8]);
        assert_eq!(td.attributes[&3].value, [0; 4]);
        assert_eq!(td.attributes[&4].value, [0; 4]);
        assert_eq!(td.attributes[&8].value, [0]);
    }

    #[test]
    fn ani_g_test_reports_optical_supervision_tlv_and_updates_mib_levels() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        // 43.9 degC -> 11238 (0x2be6), 3.30 V -> 33000 (165 * 20 mV = 0x00a5),
        // 12.0 mA -> 6000 * 2 uA (0x1770), Tx +2.50 dBm -> 17783 * 0.1 uW,
        // Rx -18.54 dBm -> 140 * 0.1 uW.
        mib.set_transceiver(TransceiverDiagnostics {
            temperature_raw: 11_238,
            voltage_raw: 33_000,
            bias_raw: 6_000,
            tx_power_raw: 17_783,
            rx_power_raw: 140,
        });

        let ani = &mib.entities[&(CLASS_ANI_G, 0x8001)];
        let rx_attr = i16::from_be_bytes(ani.attributes[&10].value.as_slice().try_into().unwrap());
        let tx_attr = i16::from_be_bytes(ani.attributes[&14].value.as_slice().try_into().unwrap());
        assert_eq!(rx_attr, -9269); // -18.538 dBm in 0.002 dBm units
        assert_eq!(tx_attr, 1250);  // +2.500 dBm in 0.002 dBm units

        // Baseline TEST (type 0x52 -> action 0x12) with self-test 0x07, matching Huawei MA5800T.
        let mut test_payload = [0u8; 32];
        test_payload[0] = ANI_G_TEST_SELF;
        let test_req = Request {
            encoding: Encoding::Baseline,
            tci: 0xb4d6,
            message_type: 0x52,
            action: ACTION_TEST,
            class_id: CLASS_ANI_G,
            entity_id: 0x8001,
            attribute_mask: 0x0700,
            payload: &test_payload,
            content: &test_payload[2..],
        };
        let resp = mib.dispatch(&test_req);
        assert_eq!(resp.result(), Some(RESULT_SUCCESS));
        assert_eq!(resp.as_bytes()[0..8], [0xb4, 0xd6, 0x32, 0x0a, 0x01, 0x07, 0x80, 0x01]);
        assert_eq!(resp.as_bytes()[8], RESULT_SUCCESS);

        let notifications = mib.take_test_results();
        assert_eq!(notifications.len(), 1);
        let note = &notifications[0];
        assert_eq!(note.encoding, Encoding::Baseline);
        assert_eq!(note.tci, 0xb4d6);
        assert_eq!(note.class_id, CLASS_ANI_G);
        assert_eq!(note.entity_id, 0x8001);
        assert_eq!(
            note.payload,
            vec![
                0x01, 0x00, 0xa5, // voltage: 165 * 20 mV = 3.30 V
                0x03, 0x16, 0x63, // rx power: (-18.5387 + 30) * 500 = 5731 (0x1663)
                0x05, 0x3f, 0x7a, // tx power: (+2.5001 + 30) * 500 = 16250 (0x3f7a)
                0x09, 0x17, 0x70, // bias: 6000 * 2 uA = 12.0 mA
                0x0c, 0x2b, 0xe6, // temperature: 11238 / 256 = 43.90 degC
            ]
        );
        let wire = Response::test_result(
            note.encoding,
            note.tci,
            note.class_id,
            note.entity_id,
            &note.payload,
        )
        .unwrap();
        assert_eq!(wire.as_bytes().len(), 44);
        assert_eq!(wire.as_bytes()[0..8], [0xb4, 0xd6, 0x1b, 0x0a, 0x01, 0x07, 0x80, 0x01]);
        assert_eq!(&wire.as_bytes()[8..23], note.payload.as_slice());
        assert_eq!(wire.as_bytes()[42..44], [0x00, 0x28]);

        // ITU-T G.988 A.3.18 optical line supervision Baseline layout (2-byte config 0x0000 +
        // byte 11 self-test 0x07, as sent by Huawei MA5800T) produces the identical 5-TLV result.
        let mut a318_payload = [0u8; 32];
        a318_payload[2] = ANI_G_TEST_SELF;
        let a318_req = Request {
            tci: 0xb6ad,
            attribute_mask: 0x0000,
            payload: &a318_payload,
            content: &a318_payload[2..],
            ..test_req
        };
        assert_eq!(mib.dispatch(&a318_req).result(), Some(RESULT_SUCCESS));
        let a318_notes = mib.take_test_results();
        assert_eq!(a318_notes.len(), 1);
        assert_eq!(a318_notes[0].tci, 0xb6ad);
        assert_eq!(a318_notes[0].payload, note.payload);

        // Extended TEST produces an 11-byte response and a 25-byte Test Result (len = 0x000f).
        let ext_payload = [ANI_G_TEST_SELF];
        let ext_req = Request {
            encoding: Encoding::Extended,
            tci: 0x1234,
            message_type: 0x52,
            action: ACTION_TEST,
            class_id: CLASS_ANI_G,
            entity_id: 0x8001,
            attribute_mask: 0,
            payload: &ext_payload,
            content: &[],
        };
        let ext_resp = mib.dispatch(&ext_req);
        assert_eq!(ext_resp.result(), Some(RESULT_SUCCESS));
        assert_eq!(ext_resp.as_bytes(), &[0x12, 0x34, 0x32, 0x0b, 0x01, 0x07, 0x80, 0x01, 0x00, 0x01, 0x00]);
        let ext_notes = mib.take_test_results();
        assert_eq!(ext_notes.len(), 1);
        let ext_wire = Response::test_result(
            ext_notes[0].encoding,
            ext_notes[0].tci,
            ext_notes[0].class_id,
            ext_notes[0].entity_id,
            &ext_notes[0].payload,
        )
        .unwrap();
        assert_eq!(ext_wire.as_bytes().len(), 25);
        assert_eq!(&ext_wire.as_bytes()[0..10], &[0x12, 0x34, 0x1b, 0x0b, 0x01, 0x07, 0x80, 0x01, 0x00, 0x0f]);

        // Unknown instance returns RESULT_UNKNOWN_INSTANCE without queuing a notification.
        let bad_inst = Request {
            entity_id: 0x8002,
            ..test_req
        };
        assert_eq!(mib.dispatch(&bad_inst).result(), Some(RESULT_UNKNOWN_INSTANCE));
        assert!(mib.take_test_results().is_empty());

        // MIB Reset preserves the live transceiver optical levels on ANI-G.
        let empty: [u8; 0] = [];
        let reset = Request {
            encoding: Encoding::Baseline,
            tci: 1,
            message_type: ACTION_MIB_RESET,
            action: ACTION_MIB_RESET,
            class_id: CLASS_ONU_DATA,
            entity_id: 0,
            attribute_mask: 0,
            payload: &empty,
            content: &empty,
        };
        assert_eq!(mib.dispatch(&reset).result(), Some(RESULT_SUCCESS));
        assert_eq!(
            mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&10].value,
            (-9269i16).to_be_bytes()
        );
    }
}
