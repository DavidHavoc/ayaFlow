#![no_std]
#![no_main]
#![allow(non_upper_case_globals)]

use aya_ebpf::{
    bindings::{__sk_buff, TC_ACT_PIPE},
    helpers::bpf_skb_load_bytes,
    macros::map,
    maps::{Array, RingBuf},
    programs::TcContext,
    EbpfContext,
};
use ayaflow_common::{ipv4_mapped, PacketEvent, PayloadEvent, MAX_PAYLOAD_LEN};
use core::ptr;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

#[no_mangle]
#[link_section = "license"]
pub static _license: [u8; 4] = *b"GPL\0";

/// Existing ring buffer for lightweight L3/L4 PacketEvent -- always active.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Second ring buffer for L7 payload events -- only written to when deep
/// inspection is enabled via CONFIG[0].
#[map]
static PAYLOAD_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Runtime configuration flags (written by userspace at load time).
///   Index 0: deep_inspect  (0 = off, 1 = on)
///   Index 1: enable_ipv6   (0 = off, 1 = on)
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(2, 0);

/// TC classifier entry point.
///
/// We set `#[link_section = "classifier/ayaflow"]` manually instead of using
/// the `#[classifier]` proc-macro.  aya-ebpf-macros 0.1.x generates a bare
/// `classifier` section, but aya 0.13.x requires the `prefix/name` format
/// to properly resolve map relocations.  Without the suffix, aya loads the
/// program with 0 instructions and the kernel verifier rejects it.
#[no_mangle]
#[link_section = "classifier/ayaflow"]
pub fn ayaflow(ctx: *mut __sk_buff) -> i32 {
    // Determine direction before wrapping in TcContext.
    // On TC ingress, ingress_ifindex is set to the interface index (non-zero).
    // On TC egress, ingress_ifindex is 0.
    let direction: u8 = if unsafe { (*ctx).ingress_ifindex } != 0 { 0 } else { 1 };
    let ctx = unsafe { TcContext::new(ctx) };
    try_classify(&ctx, direction)
}

#[inline(always)]
fn try_classify(ctx: &TcContext, direction: u8) -> i32 {
    // -- Ethernet ----------------------------------------------------------
    let data = ctx.data();
    let data_end = ctx.data_end();

    let eth_end = data + EthHdr::LEN;
    if eth_end > data_end {
        return TC_ACT_PIPE;
    }
    let eth_hdr = data as *const EthHdr;
    let ether_type = unsafe { ptr::read_unaligned(ptr::addr_of!((*eth_hdr).ether_type)) };

    match ether_type {
        EtherType::Ipv4 => classify_ipv4(ctx, direction, eth_end, data_end),
        EtherType::Ipv6 => {
            // Check CONFIG[1] -- if IPv6 capture is disabled, skip.
            if let Some(flag) = unsafe { CONFIG.get(1) } {
                if *flag == 1 {
                    return classify_ipv6(ctx, direction, eth_end, data_end);
                }
            }
            TC_ACT_PIPE
        }
        _ => TC_ACT_PIPE,
    }
}

/// Parse and emit events for IPv4 packets.
#[inline(always)]
fn classify_ipv4(ctx: &TcContext, direction: u8, ip_start: usize, data_end: usize) -> i32 {
    let ip_end = ip_start + Ipv4Hdr::LEN;
    if ip_end > data_end {
        return TC_ACT_PIPE;
    }
    let ip_hdr = ip_start as *const Ipv4Hdr;
    let proto = unsafe { ptr::read_unaligned(ptr::addr_of!((*ip_hdr).proto)) };
    let src_addr_raw = u32::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*ip_hdr).src_addr)) });
    let dst_addr_raw = u32::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*ip_hdr).dst_addr)) });
    let pkt_len =
        u16::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*ip_hdr).tot_len)) }) as u32;

    let src_addr = ipv4_mapped(src_addr_raw);
    let dst_addr = ipv4_mapped(dst_addr_raw);

    classify_transport(
        ctx,
        direction,
        proto,
        src_addr,
        dst_addr,
        4,
        pkt_len,
        EthHdr::LEN + Ipv4Hdr::LEN,
        data_end,
    )
}

/// Parse and emit events for IPv6 packets.
#[inline(always)]
fn classify_ipv6(ctx: &TcContext, direction: u8, ip_start: usize, data_end: usize) -> i32 {
    let ip_end = ip_start + Ipv6Hdr::LEN;
    if ip_end > data_end {
        return TC_ACT_PIPE;
    }
    let ip_hdr = ip_start as *const Ipv6Hdr;
    let proto = unsafe { ptr::read_unaligned(ptr::addr_of!((*ip_hdr).next_hdr)) };
    let pkt_len =
        u16::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*ip_hdr).payload_len)) }) as u32
            + Ipv6Hdr::LEN as u32; // payload_len excludes the 40-byte header itself

    // Read the raw 16-byte addresses.  in6_addr is a union wrapping [u8; 16].
    let src_addr: [u8; 16] = unsafe {
        ptr::read_unaligned(ptr::addr_of!((*ip_hdr).src_addr) as *const [u8; 16])
    };
    let dst_addr: [u8; 16] = unsafe {
        ptr::read_unaligned(ptr::addr_of!((*ip_hdr).dst_addr) as *const [u8; 16])
    };

    classify_transport(
        ctx,
        direction,
        proto,
        src_addr,
        dst_addr,
        6,
        pkt_len,
        EthHdr::LEN + Ipv6Hdr::LEN,
        data_end,
    )
}

/// Shared transport-layer (TCP/UDP) parsing and event emission for both IPv4
/// and IPv6 flows.
#[inline(always)]
fn classify_transport(
    ctx: &TcContext,
    direction: u8,
    proto: IpProto,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    addr_type: u8,
    pkt_len: u32,
    transport_offset: usize,
    data_end: usize,
) -> i32 {
    let transport_start = ctx.data() + transport_offset;
    let (src_port, dst_port, payload_offset) = match proto {
        IpProto::Tcp => {
            let tcp_end = transport_start + TcpHdr::LEN;
            if tcp_end > data_end {
                return TC_ACT_PIPE;
            }
            let tcp_hdr = transport_start as *const TcpHdr;
            let sport =
                u16::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*tcp_hdr).source)) });
            let dport =
                u16::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*tcp_hdr).dest)) });
            // TCP data offset is stored in doff(), measured in 32-bit words.
            let doff = unsafe { (*tcp_hdr).doff() };
            let tcp_header_len = doff as usize * 4;
            (sport, dport, transport_offset + tcp_header_len)
        }
        IpProto::Udp => {
            let udp_end = transport_start + UdpHdr::LEN;
            if udp_end > data_end {
                return TC_ACT_PIPE;
            }
            let udp_hdr = transport_start as *const UdpHdr;
            let sport =
                u16::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*udp_hdr).source)) });
            let dport =
                u16::from_be(unsafe { ptr::read_unaligned(ptr::addr_of!((*udp_hdr).dest)) });
            (sport, dport, transport_offset + UdpHdr::LEN)
        }
        _ => return TC_ACT_PIPE,
    };

    // -- Emit L3/L4 event (always) -----------------------------------------
    if let Some(mut buf) = EVENTS.reserve::<PacketEvent>(0) {
        let p = buf.as_mut_ptr() as *mut PacketEvent;
        unsafe {
            ptr::write(ptr::addr_of_mut!((*p).src_addr), src_addr);
            ptr::write(ptr::addr_of_mut!((*p).dst_addr), dst_addr);
            ptr::write(ptr::addr_of_mut!((*p).src_port), src_port);
            ptr::write(ptr::addr_of_mut!((*p).dst_port), dst_port);
            ptr::write(ptr::addr_of_mut!((*p).protocol), proto as u8);
            ptr::write(ptr::addr_of_mut!((*p).direction), direction);
            ptr::write(ptr::addr_of_mut!((*p).addr_type), addr_type);
            ptr::write(ptr::addr_of_mut!((*p)._pad), [0u8; 1]);
            ptr::write(ptr::addr_of_mut!((*p).pkt_len), pkt_len);
        }
        buf.submit(0);
    }

    // -- Conditionally emit L7 payload event -------------------------------
    // Only fire for DNS (port 53) or TLS (port 443) when deep_inspect is on.
    let wants_payload = (proto == IpProto::Tcp && dst_port == 443)
        || (proto == IpProto::Udp && (dst_port == 53 || src_port == 53));

    if wants_payload {
        if let Some(flag) = unsafe { CONFIG.get(0) } {
            if *flag == 1 {
                emit_payload(
                    ctx,
                    src_addr,
                    dst_addr,
                    addr_type,
                    src_port,
                    dst_port,
                    proto as u8,
                    direction,
                    pkt_len,
                    payload_offset,
                );
            }
        }
    }

    TC_ACT_PIPE
}

/// Copy up to MAX_PAYLOAD_LEN bytes, including payload in non-linear skb fragments.
#[inline(always)]
fn emit_payload(
    ctx: &TcContext,
    src_addr: [u8; 16],
    dst_addr: [u8; 16],
    addr_type: u8,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    direction: u8,
    pkt_len: u32,
    payload_offset: usize,
) {
    // data_end bounds direct access to the linear head. The skb length also
    // counts fragments that bpf_skb_load_bytes can read.
    let payload_offset = payload_offset as u32;
    let skb_len = ctx.len();
    if skb_len <= payload_offset {
        return;
    }
    // Clamp a zero-based length so the verifier can see that the helper's
    // length argument is at least one, even when the offset is variable.
    let copy_len = (skb_len - payload_offset - 1).min(MAX_PAYLOAD_LEN as u32 - 1) + 1;

    if let Some(mut buf) = PAYLOAD_EVENTS.reserve::<PayloadEvent>(0) {
        let p = buf.as_mut_ptr() as *mut PayloadEvent;
        unsafe {
            let payload = ptr::addr_of_mut!((*p).payload);
            ptr::write(payload, [0; MAX_PAYLOAD_LEN]);
            if bpf_skb_load_bytes(ctx.as_ptr().cast(), payload_offset, payload.cast(), copy_len) != 0
            {
                buf.discard(0);
                return;
            }

            ptr::write(ptr::addr_of_mut!((*p).src_addr), src_addr);
            ptr::write(ptr::addr_of_mut!((*p).dst_addr), dst_addr);
            ptr::write(ptr::addr_of_mut!((*p).src_port), src_port);
            ptr::write(ptr::addr_of_mut!((*p).dst_port), dst_port);
            ptr::write(ptr::addr_of_mut!((*p).protocol), protocol);
            ptr::write(ptr::addr_of_mut!((*p).direction), direction);
            ptr::write(ptr::addr_of_mut!((*p).addr_type), addr_type);
            ptr::write(ptr::addr_of_mut!((*p)._pad), [0u8; 1]);
            ptr::write(ptr::addr_of_mut!((*p).pkt_len), pkt_len);
            ptr::write(ptr::addr_of_mut!((*p).payload_len), copy_len as u16);
            ptr::write(ptr::addr_of_mut!((*p)._pad2), [0u8; 2]);
        }
        buf.submit(0);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
