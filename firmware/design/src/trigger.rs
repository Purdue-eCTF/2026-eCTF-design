//! Trigger GPIO for the triggered glitch payloads.
//!
//! The Faultier watches this pin (EXT0/EXT1) and fires its glitch a fixed number of cycles after the
//! rising edge. [`sequence`] is the function a payload calls *before* the code under test: it waits for
//! a byte from the host (sent once the Faultier is armed), raises the pin, runs a short hardcoded NOP
//! sled and returns with the pin still high. The next `sequence()` drives the pin low first, so it
//! still produces a rising edge; a reset also returns it low via [`init`].
//!
//! The sled is fixed on purpose. Glitch widths are now a few PIO cycles (tens of ns), so the old
//! UART-supplied loop count is gone; the host positions the pulse by sweeping its delay from the rising
//! edge instead. [`TRIGGER_NOPS`] sets the pin-high window.

use mspm0l222x_hal::{
    iomux::{InOut, Iomux, PullMode},
    mspm0l222x_pac::Gpiob,
    uart::uart0,
};

/// IOMUX PINCM index of the trigger pin (PB22 is PINCM64 on the MSPM0L2228).
pub const TRIGGER_PINCM: usize = 64;
/// GPIOB pin number of the trigger pin.
pub const TRIGGER_PIN: u8 = 22;
pub const TRIGGER_MASK: u32 = 1 << TRIGGER_PIN;

/// Number of NOPs in the fixed trigger sled.
///
/// At the 32 MHz target clock one NOP is 31.25 ns, i.e. 7.8 Faultier PIO cycles, so 8 NOPs give a
/// ~250 ns (~62 PIO cycle) high window. Keep the insertion in front of the code under test short so
/// triggered-mode timings match a real payload as closely as possible.
pub const TRIGGER_NOPS: usize = 8;

/// Configure the trigger pin as a push-pull output, driven low.
///
/// This does not power on or reset GPIOB: call it *after* `debug_isr::init`, which resets the whole bank
/// (and would otherwise wipe this pin's configuration).
pub fn init(iomux: &Iomux, gpiob: &Gpiob) {
    iomux.connect_pin(TRIGGER_PINCM, 1, InOut::Output, PullMode::None);
    gpiob
        .gpiob_doutclr31_0()
        .write(|w| unsafe { w.bits(TRIGGER_MASK) });
    gpiob
        .gpiob_doeset31_0()
        .write(|w| unsafe { w.bits(TRIGGER_MASK) });
}

/// Address of the register that drives pins in a mask high (write-1-to-set).
pub fn set_register() -> u32 {
    // SAFETY: only the address is taken, the register is not accessed.
    unsafe { Gpiob::steal() }.gpiob_doutset31_0().as_ptr() as u32
}

/// Address of the register that drives pins in a mask low (write-1-to-clear).
pub fn clear_register() -> u32 {
    // SAFETY: only the address is taken, the register is not accessed.
    unsafe { Gpiob::steal() }.gpiob_doutclr31_0().as_ptr() as u32
}

/// Wait for the byte the host sends after arming the Faultier.
///
/// The value is irrelevant: it only says "armed, go". A framing/overrun error is ignored; the pin still
/// pulses, so the host sees a missing result rather than a stuck target.
fn wait_for_go() {
    let _ = uart0().read_byte();
}

/// Drive the trigger pin high immediately (diagnostic / slow-toggle tests).
pub fn drive_high() {
    // SAFETY: set_register() is the GPIOB DOUTSET register, write-1-to-set.
    unsafe { core::ptr::write_volatile(set_register() as *mut u32, TRIGGER_MASK) };
}

/// Drive the trigger pin low immediately.
pub fn drive_low() {
    // SAFETY: clear_register() is the GPIOB DOUTCLR register, write-1-to-clear.
    unsafe { core::ptr::write_volatile(clear_register() as *mut u32, TRIGGER_MASK) };
}

/// Raise the trigger pin and run the fixed NOP sled, leaving the pin high.
///
/// The high store is a single `str` inside the asm, followed only by NOPs, so the time from the
/// rising edge to the code that follows is [`TRIGGER_NOPS`] target cycles plus one store, with
/// nothing the compiler can reorder. Leaving the pin high avoids a trailing low store in front of the
/// code under test; the next `sequence()` starts by driving it low again.
#[inline(never)]
fn run_fixed() {
    unsafe {
        core::arch::asm!(
            "str {mask}, [{set}]",
            ".rept {nops}",
            "nop",
            ".endr",
            nops = const TRIGGER_NOPS,
            mask = in(reg) TRIGGER_MASK,
            set = in(reg) set_register(),
        );
    }
}

/// Wait for the host's go byte, raise the trigger pin, run the fixed sled and return (pin still high).
///
/// Call this right before the code that should be glitched; the host times its pulse from the rising
/// edge. It prints nothing and returns no value: there is no loop count to echo.
#[inline(never)]
pub fn sequence() {
    drive_low();
    wait_for_go();
    run_fixed();
}
