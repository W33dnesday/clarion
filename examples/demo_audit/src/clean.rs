use clarion_marks as clarion;

/// Compliant positive example 1: pure guarded + locked function with zero panic risk.
#[clarion::guarded(with = [], lock = "safe_add_v1")]
pub fn safe_add(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}

/// Compliant positive example 2: explicitly declares Fs effect matching actual std::fs call.
#[clarion::guarded(with = [Fs], lock = "read_config_v1")]
pub fn read_config(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}
