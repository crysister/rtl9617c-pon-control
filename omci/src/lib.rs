// SPDX-License-Identifier: GPL-2.0-only
// Standard OMCI engine from PonWrt; RTL9617C integration is kept at this boundary.

mod config;
mod mib;
mod protocol;
mod provisioning;
mod schema;
mod security;
mod wire;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::slice;
use config::IdentityConfig;
use mib::Mib;
use protocol::{Request, Response};

#[repr(C)]
pub struct Identity {
    serial: [u8; 8],
    vendor: [u8; 4],
    equipment: [u8; 20],
    hardware: [u8; 14],
    software: [u8; 14],
    loid: [u8; 24],
    password: [u8; 12],
    operator: [u8; 4],
    psk: [u8; 16],
    has_psk: u8,
    omcc_version: u8,
    disable_enhanced_security: u8,
}

pub struct Agent {
    mib: Mib,
    mib_commit: bool,
    led_auth: u8,
    last_auth: u8,
    pending_loid_auth: Option<u8>,
    cache: VecDeque<(Vec<u8>, Response)>,
    notifications: VecDeque<Vec<u8>>,
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_new(identity: *const Identity) -> *mut Agent {
    let Some(identity) = identity.as_ref() else { return std::ptr::null_mut() };
    let vendor_id = if identity.vendor.iter().any(|&b| b != 0) {
        identity.vendor.to_vec()
    } else {
        identity.serial[..4].to_vec()
    };
    let identity = IdentityConfig {
        omcc_version: if identity.omcc_version == 0 { 0xb0 } else { identity.omcc_version },
        disable_enhanced_security: identity.disable_enhanced_security != 0,
        vendor_id,
        equipment_id: identity.equipment.to_vec(),
        hardware_version: identity.hardware.to_vec(),
        software_version: identity.software.to_vec(),
        loid: identity.loid.to_vec(),
        loid_password: identity.password.to_vec(),
        operator_id: identity.operator.to_vec(),
        serial_number: identity.serial.to_vec(),
        psk: (identity.has_psk != 0).then_some(identity.psk),
    };
    Box::into_raw(Box::new(Agent {
        mib: Mib::from_identity(&identity),
        mib_commit: false,
        led_auth: 0,
        last_auth: 0,
        pending_loid_auth: None,
        cache: VecDeque::new(),
        notifications: VecDeque::new(),
    }))
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_free(agent: *mut Agent) {
    if !agent.is_null() {
        drop(Box::from_raw(agent));
    }
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_epoch(agent: *mut Agent) {
    let Some(agent) = agent.as_mut() else { return };
    agent.led_auth = 0;
    agent.pending_loid_auth = None;
    agent.cache.clear();
    agent.notifications.clear();
    agent.mib.reset_security_session();
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_set_transceiver(
    agent: *mut Agent,
    temperature_raw: i16,
    voltage_raw: u16,
    bias_raw: u16,
    tx_power_raw: u16,
    rx_power_raw: u16,
) {
    let Some(agent) = agent.as_mut() else { return };
    agent.mib.set_transceiver(mib::TransceiverDiagnostics {
        temperature_raw,
        voltage_raw,
        bias_raw,
        tx_power_raw,
        rx_power_raw,
    });
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_led_auth(agent: *const Agent) -> u8 {
    agent.as_ref().map_or(0, |agent| agent.led_auth)
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_last_auth(agent: *const Agent) -> u8 {
    agent.as_ref().map_or(0, |agent| agent.last_auth)
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_take_loid_auth(agent: *mut Agent, status: *mut u8) -> bool {
    let Some(agent) = agent.as_mut() else { return false };
    let Some(status) = status.as_mut() else { return false };
    let Some(code) = agent.pending_loid_auth.take() else { return false };
    *status = code;
    true
}

fn update_led_auth(agent: &mut Agent, request: &Request<'_>, has_service_paths: bool) {
    if request.action == protocol::ACTION_SET && request.class_id == schema::CLASS_CTC_LOID_AUTH
        && request.entity_id == 0 && request.attribute_mask & 0x1000 != 0 {
        let status = agent.mib.loid_auth_status();
        agent.led_auth = status;
        if status != 0 {
            agent.last_auth = status;
        }
        agent.pending_loid_auth = Some(status);
    } else if has_service_paths && agent.led_auth == 0 && agent.last_auth > 1 {
        // Clear stale historical rejection once a later session provisions live GEM paths.
        agent.last_auth = 0;
    }
}

unsafe fn copy_output(bytes: &[u8], output: *mut u8, output_capacity: usize) -> i32 {
    if bytes.len() > output_capacity {
        return -28;
    }
    let Ok(len) = i32::try_from(bytes.len()) else {
        return -28;
    };
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
    len
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_broadcast(agent: *const Agent, data: *const u8, length: usize, row: *mut u8) -> i32 {
    let Some(agent) = agent.as_ref() else { return 0 };
    if data.is_null() || row.is_null() || length > isize::MAX as usize {
        return 0;
    }
    let data = slice::from_raw_parts(data, length);
    // The daemon programs the key before dispatch; a cached reply must also skip that write.
    if agent.cache.iter().any(|(key, _)| key == data) { return 0; }
    let Ok(request) = Request::parse(data) else { return 0; };
    if agent.mib.enhanced_security_enabled() && request.action == protocol::ACTION_SET
        && request.class_id == schema::CLASS_ENHANCED_SECURITY_CONTROL
        && request.entity_id == 0 && request.attribute_mask == 0x0020 && request.content.len() >= 18 {
        std::ptr::copy_nonoverlapping(request.content.as_ptr(), row, 18);
        return 1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_dispatch(
    agent: *mut Agent,
    data: *const u8,
    length: usize,
    output: *mut u8,
    output_capacity: usize,
    backend_result: i32,
) -> i32 {
    let Some(agent) = agent.as_mut() else { return -22 };
    if data.is_null() || output.is_null() || length > isize::MAX as usize {
        return -22;
    }
    let data = slice::from_raw_parts(data, length);
    let request = match Request::parse(data) {
        Ok(request) => request,
        Err(_) => return -74,
    };
    if backend_result < 0 {
        let response = Response::new(&request, protocol::RESULT_PROCESSING_ERROR);
        return copy_output(response.as_bytes(), output, output_capacity);
    }
    let cached = if request.action != protocol::ACTION_TEST {
        agent
            .cache
            .iter()
            .find(|(key, _)| key == data)
            .map(|(_, response)| response.clone())
    } else {
        None
    };
    let response = if let Some(response) = cached {
        response
    } else {
        let response = if matches!(request.action, protocol::ACTION_CREATE | protocol::ACTION_DELETE |
            protocol::ACTION_SET | protocol::ACTION_SET_TABLE | protocol::ACTION_MIB_RESET) {
            let mut candidate = agent.mib.clone();
            let response = candidate.dispatch(&request);
            if response.result() == Some(protocol::RESULT_SUCCESS) {
                let Ok(paths) = candidate.update_queue_bindings(&request).and_then(|_| paths_bytes(&candidate)) else {
                    let response = Response::new(&request, protocol::RESULT_PROCESSING_ERROR);
                    return copy_output(response.as_bytes(), output, output_capacity);
                };
                if response.as_bytes().len() > output_capacity {
                    return -28;
                }
                let has_paths = paths.len() >= 12 && (paths[2] != 0 || paths[3] != 0);
                agent.mib = candidate;
                agent.mib_commit = true;
                update_led_auth(agent, &request, has_paths);
            }
            response
        } else {
            agent.mib.dispatch(&request)
        };
        if response.as_bytes().len() > output_capacity {
            return -28;
        }
        if request.action == protocol::ACTION_MIB_RESET {
            agent.cache.clear();
            agent.notifications.clear();
        }
        if request.action != protocol::ACTION_TEST {
            if agent.cache.len() >= 32 { agent.cache.pop_front(); }
            agent.cache.push_back((data.to_vec(), response.clone()));
        }
        response
    };
    copy_output(response.as_bytes(), output, output_capacity)
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_dispatch_apply(
    agent: *mut Agent,
    data: *const u8,
    length: usize,
    output: *mut u8,
    output_capacity: usize,
    backend_result: *mut i32,
    apply: Option<unsafe extern "C" fn(*mut std::ffi::c_void, *const u8, usize) -> i32>,
    context: *mut std::ffi::c_void,
) -> i32 {
    let Some(agent) = agent.as_mut() else { return -22 };
    let Some(backend_result) = backend_result.as_mut() else { return -22 };
    if data.is_null() || output.is_null() || length > isize::MAX as usize {
        return -22;
    }
    let frame = slice::from_raw_parts(data, length);
    let request = match Request::parse(frame) {
        Ok(request) => request,
        Err(_) => return -74,
    };
    if *backend_result < 0 || agent.cache.iter().any(|(key, _)| key == frame)
        || !matches!(request.action, protocol::ACTION_CREATE | protocol::ACTION_DELETE |
            protocol::ACTION_SET | protocol::ACTION_SET_TABLE | protocol::ACTION_MIB_RESET) {
        return rtl9617c_omci_dispatch(
            agent as *mut Agent,
            data,
            length,
            output,
            output_capacity,
            *backend_result,
        );
    }
    let Some(apply) = apply else { return -22 };
    let mut candidate = agent.mib.clone();
    let response = candidate.dispatch(&request);
    if response.as_bytes().len() > output_capacity {
        return -28;
    }
    if response.result() == Some(protocol::RESULT_SUCCESS) {
        let mut has_paths = false;
        *backend_result = match candidate.update_queue_bindings(&request).and_then(|_| paths_bytes(&candidate)) {
            Ok(paths) => {
                has_paths = paths.len() >= 12 && (paths[2] != 0 || paths[3] != 0);
                apply(context, paths.as_ptr(), paths.len())
            }
            Err(error) => error,
        };
        if *backend_result < 0 {
            let response = Response::new(&request, protocol::RESULT_PROCESSING_ERROR);
            return copy_output(response.as_bytes(), output, output_capacity);
        }
        // Commit the MIB, reply cache and notifications only after hardware accepts it.
        agent.mib = candidate;
        agent.mib_commit = true;
        update_led_auth(agent, &request, has_paths);
    }
    // Dispatch against the committed MIB would execute the mutation twice.
    if request.action == protocol::ACTION_MIB_RESET {
        agent.cache.clear();
        agent.notifications.clear();
    }
    if agent.cache.len() >= 32 { agent.cache.pop_front(); }
    agent.cache.push_back((frame.to_vec(), response.clone()));
    copy_output(response.as_bytes(), output, output_capacity)
}

/// Read and clear the "MIB changed and was committed" flag for the last dispatch.
#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_take_mib_commit(agent: *mut Agent) -> bool {
    let Some(agent) = agent.as_mut() else { return false };
    let committed = agent.mib_commit;
    agent.mib_commit = false;
    committed
}

/// Render the committed MIB as UTF-8 text with sensitive fields redacted.
/// On success writes a `Box<[u8]>` allocation to `output`/`output_length`
/// (caller must release with `rtl9617c_omci_free_dump`).
#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_dump_mib(
    agent: *const Agent,
    output: *mut *mut u8,
    output_length: *mut usize,
) -> i32 {
    let Some(agent) = agent.as_ref() else { return -22 };
    if output.is_null() || output_length.is_null() { return -22; }
    let bytes = agent.mib.format_debug_dump().into_bytes().into_boxed_slice();
    let length = bytes.len();
    let raw = Box::into_raw(bytes) as *mut u8;
    *output = raw;
    *output_length = length;
    0
}

/// Release a buffer returned by `rtl9617c_omci_dump_mib`.
#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_free_dump(output: *mut u8, output_length: usize) {
    if output.is_null() { return; }
    let raw = std::ptr::slice_from_raw_parts_mut(output, output_length);
    drop(Box::from_raw(raw));
}

/// Copy a one-line provisioning summary (UTF-8, not NUL-terminated) into `output`.
/// Returns the byte length written, -22 on invalid arguments, -28 if capacity is too small.
#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_provisioning_summary(
    agent: *const Agent,
    output: *mut u8,
    output_capacity: usize,
) -> i32 {
    let Some(agent) = agent.as_ref() else { return -22 };
    if output.is_null() { return -22; }
    let summary = agent.mib.provisioning_summary();
    copy_output(summary.as_bytes(), output, output_capacity)
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_session_key(agent: *mut Agent, output: *mut u8) -> i32 {
    let Some(agent) = agent.as_mut() else { return 0 };
    if output.is_null() { return 0; }
    match agent.mib.take_pending_master_session_key() {
        Some(key) => { std::ptr::copy_nonoverlapping(key.as_ptr(), output, 16); 1 }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_key_complete(agent: *mut Agent, installed: bool) {
    let Some(agent) = agent.as_mut() else { return };
    agent.mib.complete_master_session_key_install(installed);
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_notification(
    agent: *mut Agent,
    output: *mut u8,
    output_capacity: usize,
) -> i32 {
    let Some(agent) = agent.as_mut() else { return -22 };
    if output.is_null() { return -22; }
    for change in agent.mib.take_attribute_value_changes() {
        if let Ok(response) = Response::attribute_value_change(0, change.class_id,
            change.entity_id, change.attribute_mask, &change.value) {
            agent.notifications.push_back(response.as_bytes().to_vec());
        }
    }
    for test in agent.mib.take_test_results() {
        if let Ok(response) = Response::test_result(
            test.encoding,
            test.tci,
            test.class_id,
            test.entity_id,
            &test.payload,
        ) {
            agent.notifications.push_back(response.as_bytes().to_vec());
        }
    }
    let Some(front) = agent.notifications.front() else {
        return 0;
    };
    if front.len() > output_capacity {
        return -28;
    }
    let Some(bytes) = agent.notifications.pop_front() else {
        return 0;
    };
    copy_output(&bytes, output, output_capacity)
}

#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_paths(agent: *const Agent, output: *mut u8, capacity: usize) -> i32 {
    let Some(agent) = agent.as_ref() else { return -22 };
    if output.is_null() { return -22; }
    let bytes = match paths_bytes(&agent.mib) {
        Ok(bytes) => bytes,
        Err(error) => return error,
    };
    copy_output(&bytes, output, capacity)
}


/// Project the OLT-G (ME 131) identity held by the MIB into NUL-terminated,
/// whitespace-free strings. Returns 1 when the OLT published a vendor ID,
/// 0 when the entity is still the empty template, -22 on a bad argument.
#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_olt_identity(
    agent: *const Agent,
    vendor: *mut u8,
    vendor_capacity: usize,
    equipment: *mut u8,
    equipment_capacity: usize,
    version: *mut u8,
    version_capacity: usize,
) -> i32 {
    let Some(agent) = agent.as_ref() else { return -22 };
    if vendor.is_null() || equipment.is_null() || version.is_null() {
        return -22;
    }
    if vendor_capacity == 0 || equipment_capacity == 0 || version_capacity == 0 {
        return -22;
    }
    let snapshot = agent.mib.provisioning_snapshot();
    let mut published = write_olt_text(&snapshot.olt_vendor_id, vendor, vendor_capacity);
    published |= write_olt_text(&snapshot.olt_equipment_id, equipment, equipment_capacity);
    published |= write_olt_text(&snapshot.olt_version, version, version_capacity);
    if published { 1 } else { 0 }
}

/// Project the OLT-provisioned unicast, multicast (Class 281/309), and IGMP
/// upstream (Class 309/310) VLAN IDs held by the MIB into NUL-terminated,
/// comma-separated ASCII lists (e.g. "43,85"). Returns 1 when any VLAN ID is
/// present, 0 when all sets are empty, -22 on a bad argument.
#[no_mangle]
pub unsafe extern "C" fn rtl9617c_omci_vlans(
    agent: *const Agent,
    unicast: *mut u8,
    unicast_capacity: usize,
    multicast: *mut u8,
    multicast_capacity: usize,
    igmp_upstream: *mut u8,
    igmp_upstream_capacity: usize,
) -> i32 {
    let Some(agent) = agent.as_ref() else { return -22 };
    if unicast.is_null() || multicast.is_null() || igmp_upstream.is_null() {
        return -22;
    }
    if unicast_capacity == 0 || multicast_capacity == 0 || igmp_upstream_capacity == 0 {
        return -22;
    }
    let snapshot = agent.mib.provisioning_snapshot();
    let mut any = write_vlan_csv(&snapshot.vlan_ids, unicast, unicast_capacity);
    any |= write_vlan_csv(&snapshot.multicast_vlan_ids, multicast, multicast_capacity);
    any |= write_vlan_csv(&snapshot.igmp_upstream_vlan_ids, igmp_upstream, igmp_upstream_capacity);
    if any { 1 } else { 0 }
}

fn write_vlan_csv(vlans: &BTreeSet<u16>, output: *mut u8, capacity: usize) -> bool {
    let mut text = String::new();
    for &vid in vlans {
        if !(1..=4094).contains(&vid) {
            continue;
        }
        let token = vid.to_string();
        let extra = token.len() + usize::from(!text.is_empty());
        if text.len() + extra >= capacity {
            break;
        }
        if !text.is_empty() {
            text.push(',');
        }
        text.push_str(&token);
    }
    if text.is_empty() {
        unsafe { *output = 0 };
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), output, text.len());
        *output.add(text.len()) = 0;
    }
    true
}

/// OMCI text attributes are space padded, and the daemon publishes its state
/// as whitespace-delimited key=value tokens, so each field must stay a single
/// token. Spaces become underscores and trailing padding is dropped.
fn write_olt_text(text: &str, output: *mut u8, capacity: usize) -> bool {
    let mut buffer: Vec<u8> = text
        .bytes()
        .take_while(|byte| *byte != 0)
        .map(|byte| {
            if byte == b' ' || byte < 0x20 || byte >= 0x7f || byte == b'"' || byte == b'\\' {
                b'_'
            } else {
                byte
            }
        })
        .collect();
    while buffer.last() == Some(&b'_') {
        buffer.pop();
    }
    if buffer.is_empty() || buffer.len() >= capacity {
        unsafe { *output = 0 };
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(buffer.as_ptr(), output, buffer.len());
        *output.add(buffer.len()) = 0;
    }
    true
}

fn paths_bytes(mib: &Mib) -> Result<Vec<u8>, i32> {
    let snapshot = mib.provisioning_snapshot();
    let paths = snapshot.data_paths;
    if paths.len() > 248 { return Err(-28); }
    let profiles: Vec<_> = snapshot.vlan_profiles.into_iter().filter(|profile|
        paths.iter().any(|path| path.vlan_profiles.contains(&Some(profile.entity_id)))).collect();
    if profiles.iter().any(|profile| profile.rows.len() > 32) { return Err(-28); }
    let graph = mib.data_path_graph();
    let entity = |class, id| graph.entities.iter().find(|e| e.class_id == class && e.entity_id == id);
    fn attribute(e: &provisioning::DataPathEntity, index: u8) -> Option<&[u8]> {
        e.attributes.iter().find(|a| a.index == index).map(|a| a.value.as_slice())
    }
    let word = |e: &provisioning::DataPathEntity, index| attribute(e, index)
        .and_then(|value| value.get(0..2))
        .map(|value| u16::from_be_bytes([value[0], value[1]]));
    let ctp = |gem: u16| graph.entities.iter().find(|e| e.class_id == schema::CLASS_GEM_PORT_NETWORK_CTP
        && word(e, 1) == Some(gem));
    let mut active = BTreeSet::new();
    for &binding in graph.gem_queue_bindings.values() { active.insert(binding); }
    for &id in &graph.configured_queues {
        if graph.gem_queue_bindings.values().any(|binding| binding.0 == id) { continue; }
        let queue = entity(schema::CLASS_PRIORITY_QUEUE, id).ok_or(-22)?;
        let related = attribute(queue, 6).and_then(|v| v.get(0..2)).ok_or(-22)?;
        active.insert((id, u16::from_be_bytes([related[0], related[1]])));
    }
    // The original wrapper activates only queues referenced by GEMs or explicitly set by the OLT.
    let mut groups = BTreeMap::<u16, Vec<(u16, u16, u8)>>::new();
    for (id, owner) in active {
        let queue = entity(schema::CLASS_PRIORITY_QUEUE, id).ok_or(-22)?;
        let related = attribute(queue, 6).filter(|v| v.len() >= 4).ok_or(-22)?;
        let priority = u16::from_be_bytes([related[2], related[3]]);
        let scheduler = word(queue, 7).ok_or(-22)?;
        let policy = if scheduler & 0x8000 != 0 {
            let scheduler = entity(schema::CLASS_TRAFFIC_SCHEDULER, scheduler).ok_or(-22)?;
            *attribute(scheduler, 3).and_then(|v| v.first()).ok_or(-22)?
        } else {
            *attribute(entity(schema::CLASS_TCONT, owner).ok_or(-22)?, 3)
                .and_then(|v| v.first())
                .ok_or(-22)?
        };
        if !(0x8000..0x801f).contains(&owner) { return Err(-22); }
        let weight = if policy == 2 {
            let weight = *attribute(queue, 8).and_then(|v| v.first()).ok_or(-22)?;
            if weight == 0 { return Err(-22); }
            weight
        } else { 0 };
        groups.entry(owner).or_default().push((id, priority, weight));
    }
    let mut mapping = BTreeMap::<(u16, u16), u8>::new();
    let mut weights = BTreeMap::<u16, [u8; 8]>::new();
    for (owner, mut queues) in groups {
        // libomci_mib.so:0x19aa8: WRR first; SP priority descending; equal SP priority by ME ID.
        queues.sort_by(|a, b| match (a.2 != 0, b.2 != 0) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => b.1.cmp(&a.1).then(a.0.cmp(&b.0)),
            (true, true) => std::cmp::Ordering::Equal,
        });
        let weighted = queues.iter().filter(|queue| queue.2 != 0).count();
        // PVT queues 0 and 1 share their SP/WRR selection; reserve an unused WRR partner.
        let partner = usize::from(weighted == 1);
        if queues.len() + partner > 8 { return Err(-28); }
        let mut table = [0; 8];
        for (rank, (id, _, weight)) in queues.into_iter().enumerate() {
            let slot = rank + if rank >= weighted { partner } else { 0 };
            let Some(cell) = table.get_mut(slot) else { return Err(-28); };
            mapping.insert((id, owner), slot as u8);
            *cell = weight;
        }
        if partner != 0 { table[1] = table[0]; }
        weights.insert(owner, table);
    }
    let mut active_tconts = BTreeSet::new();
    let profiles_len = u16::try_from(profiles.len()).map_err(|_| -28)?;
    let mut bytes = Vec::with_capacity(12 + paths.len() * 50 + profiles.len() * 544 + 31 * 12);
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&(paths.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&profiles_len.to_le_bytes());
    bytes.extend_from_slice(&[0; 6]);
    for path in paths {
        let mut alloc_id = path.alloc_id;
        let mut tcont = 0;
        let mut queue = 0;
        let mut encrypted = 0;
        if let Some(ctp) = ctp(path.gem_id) {
            if !path.multicast && path.pbit_mask != 0 {
                let binding = *graph.gem_queue_bindings.get(&ctp.entity_id).ok_or(-2)?;
                let owner = binding.1;
                if !(0x8000..0x801f).contains(&owner) { return Err(-22); }
                let slot = *mapping.get(&binding).ok_or(-22)?;
                alloc_id = word(entity(schema::CLASS_TCONT, owner).ok_or(-22)?, 1).ok_or(-22)?;
                if alloc_id == u16::MAX { return Err(-22); }
                tcont = owner - 0x8000 + 1;
                queue = slot;
                active_tconts.insert(owner);
            }
            if let Some(&first) = attribute(ctp, 10).and_then(|v| v.first()) {
                encrypted = u8::from(first == 1);
            }
        }
        bytes.extend_from_slice(&alloc_id.to_le_bytes());
        bytes.extend_from_slice(&path.gem_id.to_le_bytes());
        bytes.extend_from_slice(&path.vlan_id.to_le_bytes());
        bytes.push(path.pbit_mask);
        bytes.push(u8::from(path.multicast));
        bytes.push(queue);
        bytes.push(encrypted);
        bytes.extend_from_slice(&tcont.to_le_bytes());
        bytes.push(path.downstream_pbits);
        for id in path.vlan_profiles {
            let index = id.and_then(|id| profiles.iter().position(|profile| profile.entity_id == id))
                .and_then(|index| u16::try_from(index).ok()).unwrap_or(u16::MAX);
            bytes.extend_from_slice(&index.to_le_bytes());
        }
        bytes.push(path.vlan_exclude);
        bytes.push(path.unmarked_mode);
        bytes.push(path.default_priority);
        bytes.extend_from_slice(&path.mapper_dscp);
    }
    for profile in profiles {
        bytes.extend_from_slice(&profile.entity_id.to_le_bytes());
        bytes.extend_from_slice(&profile.input_tpid.to_le_bytes());
        bytes.extend_from_slice(&profile.output_tpid.to_le_bytes());
        bytes.push(profile.downstream_mode);
        bytes.push(profile.rows.len() as u8);
        bytes.extend_from_slice(&profile.dscp);
        for row in profile.rows { bytes.extend_from_slice(&row); }
    }
    let mut schedulers = 0u16;
    for owner in active_tconts {
        if !(0x8000..0x801f).contains(&owner) { return Err(-22); }
        let table = *weights.get(&owner).ok_or(-22)?;
        if table == [0; 8] { continue; }
        bytes.extend_from_slice(&(owner - 0x8000 + 1).to_le_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&table);
        schedulers += 1;
    }
    bytes[6..8].copy_from_slice(&schedulers.to_le_bytes());
    let length = u32::try_from(bytes.len()).map_err(|_| -28)?;
    bytes[8..12].copy_from_slice(&length.to_le_bytes());
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_identity() -> Identity {
        Identity {
            serial: *b"TEST1234",
            vendor: [0; 4],
            equipment: [0; 20],
            hardware: [0; 14],
            software: [0; 14],
            loid: [0; 24],
            password: [0; 12],
            operator: *b"CTC\0",
            psk: [0x42; 16],
            has_psk: 1,
            omcc_version: 0xb0,
            disable_enhanced_security: 0,
        }
    }

    #[test]
    fn ffi_onu_g_vendor_id_defaults_to_serial_and_allows_override() {
        fn get_onu_g_attr(agent: *mut Agent, mask: u16) -> [u8; protocol::BASELINE_LEN] {
            let mut req = [0u8; protocol::BASELINE_LEN];
            req[0..2].copy_from_slice(&0x0010u16.to_be_bytes());
            req[2] = protocol::ACTION_GET;
            req[3] = protocol::DEVICE_ID_BASELINE;
            req[4..6].copy_from_slice(&schema::CLASS_ONU_G.to_be_bytes());
            req[8..10].copy_from_slice(&mask.to_be_bytes());
            let mut resp = [0u8; protocol::BASELINE_LEN];
            let rc = unsafe {
                rtl9617c_omci_dispatch(agent, req.as_ptr(), req.len(), resp.as_mut_ptr(), resp.len(), 0)
            };
            assert_eq!(rc, protocol::BASELINE_LEN as i32);
            assert_eq!(resp[8], protocol::RESULT_SUCCESS);
            assert_eq!(&resp[9..11], &mask.to_be_bytes());
            resp
        }

        // Unset vendor ([0; 4]) falls back to first 4 bytes of serial_number.
        let id_default = test_identity();
        let agent = unsafe { rtl9617c_omci_new(&id_default) };
        assert!(!agent.is_null());
        let resp = get_onu_g_attr(agent, 0x8000);
        assert_eq!(&resp[11..15], b"TEST");
        unsafe { rtl9617c_omci_free(agent) };

        // Explicit 4-byte vendor override replaces ONU-G attr 1 while keeping SN attr 3 intact.
        let mut id_override = test_identity();
        id_override.vendor = *b"ZTEG";
        let agent = unsafe { rtl9617c_omci_new(&id_override) };
        assert!(!agent.is_null());
        let resp_vendor = get_onu_g_attr(agent, 0x8000);
        assert_eq!(&resp_vendor[11..15], b"ZTEG");
        let resp_sn = get_onu_g_attr(agent, 0x2000);
        assert_eq!(&resp_sn[11..19], b"TEST1234");
        unsafe { rtl9617c_omci_free(agent) };

        // Short vendor override (< 4 bytes) is NUL-padded to 4 bytes.
        let mut id_short = test_identity();
        id_short.vendor = *b"CT\0\0";
        let agent = unsafe { rtl9617c_omci_new(&id_short) };
        assert!(!agent.is_null());
        let resp_short = get_onu_g_attr(agent, 0x8000);
        assert_eq!(&resp_short[11..15], b"CT\0\0");
        unsafe { rtl9617c_omci_free(agent) };
    }

    unsafe extern "C" fn ok_apply(_ctx: *mut std::ffi::c_void, _paths: *const u8, _len: usize) -> i32 {
        0
    }

    #[test]
    fn ffi_dispatch_and_notification_enforce_output_capacity() {
        let id = test_identity();
        let agent = unsafe { rtl9617c_omci_new(&id) };
        assert!(!agent.is_null());

        let mut get_frame = [0u8; protocol::BASELINE_LEN];
        get_frame[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        get_frame[2] = protocol::ACTION_GET;
        get_frame[3] = protocol::DEVICE_ID_BASELINE;
        get_frame[4..6].copy_from_slice(&schema::CLASS_ONU_G.to_be_bytes());
        get_frame[8..10].copy_from_slice(&0x8000u16.to_be_bytes());

        // Undersized buffer must return -28 (-ENOSPC) and never touch canary bytes.
        let mut small = [0xAAu8; 64];
        let rc = unsafe {
            rtl9617c_omci_dispatch(agent, get_frame.as_ptr(), get_frame.len(), small.as_mut_ptr(), 16, 0)
        };
        assert_eq!(rc, -28);
        assert!(small.iter().all(|&b| b == 0xAA));

        // Same via dispatch_apply (both GET fallback and MIB_RESET mutation path).
        let mut backend_result = 0;
        let rc = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                get_frame.as_ptr(),
                get_frame.len(),
                small.as_mut_ptr(),
                16,
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, -28);
        assert!(small.iter().all(|&b| b == 0xAA));

        let mut reset_frame = [0u8; protocol::BASELINE_LEN];
        reset_frame[0..2].copy_from_slice(&0x0002u16.to_be_bytes());
        reset_frame[2] = protocol::ACTION_MIB_RESET;
        reset_frame[3] = protocol::DEVICE_ID_BASELINE;
        reset_frame[4..6].copy_from_slice(&schema::CLASS_ONU_DATA.to_be_bytes());
        let rc = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                reset_frame.as_ptr(),
                reset_frame.len(),
                small.as_mut_ptr(),
                16,
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, -28);
        assert!(small.iter().all(|&b| b == 0xAA));

        // Sufficient buffer succeeds.
        let mut full = [0u8; 64];
        let rc = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                reset_frame.as_ptr(),
                reset_frame.len(),
                full.as_mut_ptr(),
                full.len(),
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, protocol::BASELINE_LEN as i32);

        // Notification capacity check must preserve queued notification on -28.
        unsafe { rtl9617c_omci_key_complete(agent, true) };
        let rc = unsafe { rtl9617c_omci_notification(agent, small.as_mut_ptr(), 16) };
        assert_eq!(rc, -28);
        assert!(small.iter().all(|&b| b == 0xAA));

        let rc = unsafe { rtl9617c_omci_notification(agent, full.as_mut_ptr(), full.len()) };
        assert_eq!(rc, protocol::BASELINE_LEN as i32);
        let rc = unsafe { rtl9617c_omci_notification(agent, full.as_mut_ptr(), full.len()) };
        assert_eq!(rc, 0);

        unsafe { rtl9617c_omci_free(agent) };
    }

    #[test]
    fn omci_vlans_ffi_formats_csv_and_validates_buffers() {
        let mut identity = Identity {
            serial: *b"TEST1234",
            vendor: *b"TEST",
            equipment: [0; 20],
            hardware: [0; 14],
            software: [0; 14],
            loid: [0; 24],
            password: [0; 12],
            operator: [0; 4],
            psk: [0; 16],
            has_psk: 0,
            omcc_version: 0xb0,
            disable_enhanced_security: 0,
        };
        let agent = unsafe { rtl9617c_omci_new(&identity as *const Identity) };
        assert!(!agent.is_null());

        let mut u = [0xAAu8; 32];
        let mut m = [0xAAu8; 32];
        let mut g = [0xAAu8; 32];
        assert_eq!(
            unsafe { rtl9617c_omci_vlans(std::ptr::null(), u.as_mut_ptr(), 32, m.as_mut_ptr(), 32, g.as_mut_ptr(), 32) },
            -22
        );
        assert_eq!(
            unsafe { rtl9617c_omci_vlans(agent, u.as_mut_ptr(), 0, m.as_mut_ptr(), 32, g.as_mut_ptr(), 32) },
            -22
        );
        // Fresh MIB has no provisioned VLANs.
        assert_eq!(
            unsafe { rtl9617c_omci_vlans(agent, u.as_mut_ptr(), 32, m.as_mut_ptr(), 32, g.as_mut_ptr(), 32) },
            0
        );
        assert_eq!(u[0], 0);
        assert_eq!(m[0], 0);
        assert_eq!(g[0], 0);

        // Verify CSV formatting helper handles sorted multi-VIDs and tight buffer without truncating mid-VID.
        let vids = BTreeSet::from([43u16, 85, 3961, 0, 4095]);
        assert!(write_vlan_csv(&vids, m.as_mut_ptr(), m.len()));
        let s = std::ffi::CStr::from_bytes_until_nul(&m).unwrap().to_str().unwrap();
        assert_eq!(s, "43,85,3961");

        let mut tiny = [0xAAu8; 7]; // fits "43,85\0" (6 bytes), rejects ",3961"
        assert!(write_vlan_csv(&vids, tiny.as_mut_ptr(), tiny.len()));
        let s_tiny = std::ffi::CStr::from_bytes_until_nul(&tiny).unwrap().to_str().unwrap();
        assert_eq!(s_tiny, "43,85");

        let _ = &mut identity;
        unsafe { rtl9617c_omci_free(agent) };
    }

    #[test]
    fn ani_g_test_ffi_emits_response_and_test_result_on_every_attempt() {
        let identity = Identity {
            serial: *b"HWTC1234",
            vendor: *b"HWTC",
            equipment: [0; 20],
            hardware: [0; 14],
            software: [0; 14],
            loid: [0; 24],
            password: [0; 12],
            operator: [0; 4],
            psk: [0; 16],
            has_psk: 0,
            omcc_version: 0xb0,
            disable_enhanced_security: 0,
        };
        let agent = unsafe { rtl9617c_omci_new(&identity as *const Identity) };
        assert!(!agent.is_null());

        unsafe { rtl9617c_omci_set_transceiver(agent, 11_238, 33_000, 6_000, 0, 140) };

        let mut test_frame = [0u8; protocol::BASELINE_LEN];
        test_frame[0..2].copy_from_slice(&0xb4d6u16.to_be_bytes());
        test_frame[2] = 0x52; // AR=1, ACTION_TEST (0x12)
        test_frame[3] = protocol::DEVICE_ID_BASELINE;
        test_frame[4..6].copy_from_slice(&schema::CLASS_ANI_G.to_be_bytes());
        test_frame[6..8].copy_from_slice(&0x8001u16.to_be_bytes());
        test_frame[8] = 0x07;
        test_frame[42..44].copy_from_slice(&0x0028u16.to_be_bytes());

        unsafe extern "C" fn ok_apply(_ctx: *mut std::ffi::c_void, _p: *const u8, _l: usize) -> i32 {
            0
        }

        // Attempt 1 (tx_power_raw = 0 -> TLV 0x05 reports 0x0000).
        let mut out = [0u8; 64];
        let mut backend_result = 0;
        let rc = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                test_frame.as_ptr(),
                test_frame.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 44);
        assert_eq!(&out[0..9], &[0xb4, 0xd6, 0x32, 0x0a, 0x01, 0x07, 0x80, 0x01, 0x00]);

        let mut note = [0u8; 64];
        let nrc = unsafe { rtl9617c_omci_notification(agent, note.as_mut_ptr(), note.len()) };
        assert_eq!(nrc, 44);
        assert_eq!(&note[0..8], &[0xb4, 0xd6, 0x1b, 0x0a, 0x01, 0x07, 0x80, 0x01]);
        assert_eq!(&note[14..17], &[0x05, 0x00, 0x00]);

        // Retransmission with identical frame after TX burst power becomes non-zero must not
        // return a cached response without a fresh Test Result notification.
        unsafe { rtl9617c_omci_set_transceiver(agent, 11_238, 33_000, 6_000, 17_783, 140) };
        let rc2 = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                test_frame.as_ptr(),
                test_frame.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc2, 44);
        let nrc2 = unsafe { rtl9617c_omci_notification(agent, note.as_mut_ptr(), note.len()) };
        assert_eq!(nrc2, 44);
        assert_eq!(&note[14..17], &[0x05, 0x3f, 0x7a]);

        unsafe { rtl9617c_omci_free(agent) };
    }

    #[test]
    fn ctc_loid_auth_persists_last_rejection_across_epoch_and_clears_on_success() {
        let identity = Identity {
            serial: *b"ZTEG1234",
            vendor: *b"ZTEG",
            equipment: [0; 20],
            hardware: [0; 14],
            software: [0; 14],
            loid: [0; 24],
            password: [0; 12],
            operator: *b"CTC\0",
            psk: [0; 16],
            has_psk: 0,
            omcc_version: 0x86,
            disable_enhanced_security: 0,
        };
        let agent = unsafe { rtl9617c_omci_new(&identity as *const Identity) };
        assert!(!agent.is_null());

        unsafe extern "C" fn ok_apply(_ctx: *mut std::ffi::c_void, _p: *const u8, _l: usize) -> i32 {
            0
        }

        // OLT writes Class 65530 Attr 4 = 0x02 (LOID does not exist).
        let mut set_loid = [0u8; protocol::BASELINE_LEN];
        set_loid[0..2].copy_from_slice(&0xb685u16.to_be_bytes());
        set_loid[2] = 0x48; // AR=1, ACTION_SET (0x08)
        set_loid[3] = protocol::DEVICE_ID_BASELINE;
        set_loid[4..6].copy_from_slice(&schema::CLASS_CTC_LOID_AUTH.to_be_bytes());
        set_loid[8..10].copy_from_slice(&0x1000u16.to_be_bytes());
        set_loid[10] = 0x02;
        set_loid[42..44].copy_from_slice(&0x0028u16.to_be_bytes());

        let mut out = [0u8; 64];
        let mut backend_result = 0;
        let rc = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                set_loid.as_ptr(),
                set_loid.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 44);
        assert_eq!(out[8], protocol::RESULT_SUCCESS);
        assert_eq!(unsafe { rtl9617c_omci_led_auth(agent) }, 2);
        assert_eq!(unsafe { rtl9617c_omci_last_auth(agent) }, 2);

        let mut event_code = 0u8;
        assert!(unsafe { rtl9617c_omci_take_loid_auth(agent, &mut event_code) });
        assert_eq!(event_code, 2);
        assert!(!unsafe { rtl9617c_omci_take_loid_auth(agent, &mut event_code) });

        // OLT Deactivate_ONU-ID triggers a new session epoch: live led_auth and MIB Attr 4
        // reset to 0, while last_auth preserves 0x02 for LuCI / diagnostics.
        unsafe { rtl9617c_omci_epoch(agent) };
        assert_eq!(unsafe { rtl9617c_omci_led_auth(agent) }, 0);
        assert_eq!(unsafe { rtl9617c_omci_last_auth(agent) }, 2);
        assert_eq!(unsafe { (*agent).mib.loid_auth_status() }, 0);

        // Next session succeeds with Attr 4 = 0x01 (Authenticated).
        set_loid[0..2].copy_from_slice(&0xb6b1u16.to_be_bytes());
        set_loid[10] = 0x01;
        let rc2 = unsafe {
            rtl9617c_omci_dispatch_apply(
                agent,
                set_loid.as_ptr(),
                set_loid.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut backend_result,
                Some(ok_apply),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc2, 44);
        assert_eq!(unsafe { rtl9617c_omci_led_auth(agent) }, 1);
        assert_eq!(unsafe { rtl9617c_omci_last_auth(agent) }, 1);
        assert!(unsafe { rtl9617c_omci_take_loid_auth(agent, &mut event_code) });
        assert_eq!(event_code, 1);

        unsafe { rtl9617c_omci_free(agent) };
    }
}
