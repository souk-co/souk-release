//! Zero-dependency deterministic `wasm32-unknown-unknown` guest contract for Leave-One-Out
//! marginal attribution (`on_settle(pool, combined_score, count)` over linear memory).
//!
//! ABI:
//! - `souk_alloc(len: u32) -> u32`: bump-allocates guest input buffer.
//! - `souk_eval_loo(ptr: u32, len: u32) -> u64`: reads little-endian binary frame:
//!     `[pool: u64][combined_score: i64][n: u32][score_without_0: i64]...[score_without_{n-1}: i64]`
//!   and writes output frame `[distributed: u64][refund: u64][payout_0: u64]...[payout_{n-1}: u64]`,
//!   returning `(out_ptr as u64) << 32 | (out_len as u64)`.

static mut HEAP: [u8; 65536] = [0u8; 65536];
static mut OFFSET: usize = 0;

#[unsafe(no_mangle)]
pub extern "C" fn souk_reset() {
    unsafe {
        OFFSET = 0;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn souk_alloc(len: u32) -> u32 {
    let need = len as usize;
    unsafe {
        let cur = OFFSET;
        let cap = core::ptr::addr_of!(HEAP).cast::<u8>();
        if cur.saturating_add(need) > 65536 {
            return 0;
        }
        OFFSET = cur + need;
        cap.add(cur) as u32
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[off..off + 4]);
    u32::from_le_bytes(b)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    i64::from_le_bytes(b)
}

#[unsafe(no_mangle)]
pub extern "C" fn souk_eval_loo(ptr: u32, len: u32) -> u64 {
    let in_len = len as usize;
    if in_len < 20 {
        return 0;
    }
    let input = unsafe { core::slice::from_raw_parts(ptr as *const u8, in_len) };
    let pool = read_u64_le(input, 0);
    let combined = read_i64_le(input, 8);
    let n = read_u32_le(input, 16) as usize;
    if in_len != 20 + n.saturating_mul(8) {
        return 0;
    }

    let out_bytes_len = 16 + n.saturating_mul(8);
    let out_ptr = souk_alloc(out_bytes_len as u32);
    if out_ptr == 0 && out_bytes_len > 0 {
        return 0;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(out_ptr as *mut u8, out_bytes_len) };

    let mut sum_marginals: u128 = 0;
    for i in 0..n {
        let without = read_i64_le(input, 20 + i * 8);
        let delta = i128::from(combined) - i128::from(without);
        if delta > 0 {
            sum_marginals = sum_marginals.saturating_add(delta as u128);
        }
    }

    let mut distributed: u64 = 0;
    let pool_u128 = u128::from(pool);
    for i in 0..n {
        let without = read_i64_le(input, 20 + i * 8);
        let delta = i128::from(combined) - i128::from(without);
        let share: u64 = if delta <= 0 || sum_marginals == 0 {
            0
        } else {
            let m = delta as u128;
            let raw = if sum_marginals <= pool_u128 {
                m
            } else {
                (pool_u128 * m) / sum_marginals
            };
            raw as u64
        };
        distributed = distributed.saturating_add(share);
        out[16 + i * 8..16 + (i + 1) * 8].copy_from_slice(&share.to_le_bytes());
    }
    let refund = pool.saturating_sub(distributed);
    out[0..8].copy_from_slice(&distributed.to_le_bytes());
    out[8..16].copy_from_slice(&refund.to_le_bytes());

    ((out_ptr as u64) << 32) | (out_bytes_len as u64)
}
