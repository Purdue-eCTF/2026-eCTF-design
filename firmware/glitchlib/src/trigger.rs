//! Trigger GPIO (GPIOB pin chosen in the config) for triggered glitch tests (called from the C payload). See the original design's
//! `trigger.rs` for the rationale; the pin is a runtime value here, and the pulse is built from the
//! set/clear register addresses so no pin number is baked into the asm.

use crate::{hw, uart};
use core::sync::atomic::{AtomicU32, Ordering};

pub const DISABLED: u8 = 0xFF;

/// Number of NOPs in the fixed trigger sled (~250 ns at 32 MHz).
pub const TRIGGER_NOPS: usize = 8;

static MASK: AtomicU32 = AtomicU32::new(0);

/// Configure the trigger pin as a push-pull output and drive it low. Needs GPIOB powered
/// (see `power_on_gpiob`).
pub fn init(pincm: u8, pin: u8) {
    if pin == DISABLED {
        return;
    }
    // Clear the output level and enable the driver *before* connecting the pad, so the pin never sees a stale
    // high level from the design's earlier GPIO state: it is low from the moment it is connected.
    hw::make_output_low(pin);
    hw::connect_gpio(pincm, hw::Dir::Output, false);
    MASK.store(1 << pin, Ordering::Relaxed);
    drive_low();
}

pub fn drive_high() {
    let m = MASK.load(Ordering::Relaxed);
    // SAFETY: GPIOB DOUTSET, write-1-to-set.
    unsafe { core::ptr::write_volatile(hw::set_register(), m) };
}

pub fn drive_low() {
    let m = MASK.load(Ordering::Relaxed);
    // SAFETY: GPIOB DOUTCLR, write-1-to-clear.
    unsafe { core::ptr::write_volatile(hw::clear_register(), m) };
}

#[inline(never)]
fn run_fixed() {
    unsafe {
        core::arch::asm!(
            "str {mask}, [{set}]",
            ".rept {nops}",
            "nop",
            ".endr",
            nops = const TRIGGER_NOPS,
            mask = in(reg) MASK.load(Ordering::Relaxed),
            set = in(reg) hw::set_register(),
        );
    }
}

/// Drive the trigger low, wait for the host's go byte, raise the trigger, run the fixed sled and return
/// (pin still high). Does nothing but the wait if the trigger is disabled.
///
/// The initial `drive_low` makes sure the pin starts low for every run, even if an earlier test left it high
/// (or the previous `dbg_trigger_sequence` left it high), so the host always sees a rising edge. The pin
/// stays high after the sled so the code under test follows as closely as possible; call
/// `dbg_trigger_low()` after the sequence if the next step needs the falling edge (e.g. edge timing).
#[inline(never)]
pub fn sequence() {
    drive_low();
    let _ = uart::read_byte();
    if MASK.load(Ordering::Relaxed) != 0 {
        run_fixed();
    }
}
