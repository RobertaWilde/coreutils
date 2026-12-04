// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

// spell-checker:ignore (vars) fperm srwx

//! Set of functions to parse modes

use std::ffi::OsString;
use std::ops::Range;

#[cfg(unix)]
use std::fs::{DirBuilder, File, OpenOptions};
#[cfg(unix)]
use std::path::Path;

#[cfg(windows)]
use libc::umask;

use crate::quoting_style::escape_control_chars;
use crate::translate;

/// All Unix mode bits that can appear in a creation mode.
pub const MODE_ALL_BITS: u32 = 0o7777;
/// The ordinary read/write/execute permission bits.
pub const MODE_PERMISSION_BITS: u32 = 0o777;
/// The setuid, setgid and sticky bits.
pub const MODE_SPECIAL_BITS: u32 = 0o7000;
/// The mode used by utilities that create a regular output file by default.
pub const DEFAULT_FILE_MODE: u32 = 0o666;
/// The mode used by utilities that create a directory by default.
pub const DEFAULT_DIR_MODE: u32 = 0o777;

/// A creation mode that cannot be used safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CreationModeError {
    /// The caller declared mode bits outside the Unix mode mask.
    #[error("creation mode {0:o} contains bits outside {MODE_ALL_BITS:o}")]
    ModeOutOfRange(u32),
    /// A regular file would be created with setuid or setgid already set.
    ///
    /// Those bits must be applied only after ownership is finalized, otherwise
    /// a failed chown can leave a privileged executable owned by the caller.
    #[error("refusing to create a regular file with privileged bits in mode {0:o}")]
    PrivilegedRegularFile(u32),
}

/// Compute the mode a newly created inode receives.
///
/// The declared mode is the mode requested by the caller. The umask removes
/// bits from it, exactly like the kernel does for `open(2)`, `mkdir(2)` and
/// `mkfifo(2)`: a set bit in `umask` clears the corresponding bit in the
/// final mode. Only the twelve Unix mode bits are considered.
///
/// An existing target is not affected by this function. Callers that need to
/// distinguish creation from opening an existing inode should use
/// [`creation_mode_for_target`].
///
/// # Examples
///
/// ```
/// use uucore::mode::creation_mode;
///
/// assert_eq!(creation_mode(0o666, 0o022), 0o644);
/// assert_eq!(creation_mode(0o4755, 0o022), 0o4755);
/// assert_eq!(creation_mode(0o777, 0o777), 0);
/// ```
pub const fn creation_mode(declared_mode: u32, umask: u32) -> u32 {
    (declared_mode & MODE_ALL_BITS) & !(umask & MODE_ALL_BITS)
}

/// Compute the mode to apply when the target may already exist.
///
/// If `existing_mode` is `Some`, the existing inode keeps its mode. Otherwise
/// the result is [`creation_mode`]. This mirrors the kernel: the mode argument
/// to a creating open is ignored when the inode already exists.
pub const fn creation_mode_for_target(
    declared_mode: u32,
    umask: u32,
    existing_mode: Option<u32>,
) -> u32 {
    match existing_mode {
        Some(mode) => mode & MODE_ALL_BITS,
        None => creation_mode(declared_mode, umask),
    }
}

/// Validate a declared creation mode before computing its final mode.
///
/// This rejects declarations that contain bits outside the Unix mode mask.
pub const fn checked_creation_mode(
    declared_mode: u32,
    umask: u32,
) -> Result<u32, CreationModeError> {
    if declared_mode & !MODE_ALL_BITS != 0 {
        return Err(CreationModeError::ModeOutOfRange(declared_mode));
    }
    Ok(creation_mode(declared_mode, umask))
}

/// Validate a declared creation mode for a regular file.
///
/// In addition to [`checked_creation_mode`], this refuses setuid and setgid
/// bits at creation time. They are privilege-changing bits and must only be
/// applied after ownership has been finalized.
pub const fn checked_file_creation_mode(
    declared_mode: u32,
    umask: u32,
) -> Result<u32, CreationModeError> {
    match checked_creation_mode(declared_mode, umask) {
        Err(error) => Err(error),
        Ok(_) if declared_mode & 0o6000 != 0 => {
            Err(CreationModeError::PrivilegedRegularFile(declared_mode))
        }
        Ok(mode) => Ok(mode),
    }
}

/// A mode string that does not parse, and the part of it that is at fault.
///
/// `span` is a byte range inside the mode string that was handed to the parser,
/// so that a caller can point a caret at the one clause — often the one
/// character — that broke it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ModeError {
    pub message: String,
    pub span: Range<usize>,
    pub kind: ModeErrorKind,
}

/// What went wrong, for callers that want to say more than the message does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeErrorKind {
    /// Something other than `+`, `-` or `=` where an operator was expected.
    InvalidOperator,
    /// Who the clause applies to, and then nothing.
    MissingOperator,
    /// A numeric mode that is not octal, or is out of range.
    InvalidNumber,
}

impl ModeError {
    fn new(message: String, span: Range<usize>, kind: ModeErrorKind) -> Self {
        Self {
            message,
            span,
            kind,
        }
    }

    /// Move the range so that it is relative to a string starting `offset`
    /// bytes earlier.
    fn shift(self, offset: usize) -> Self {
        Self {
            span: self.span.start + offset..self.span.end + offset,
            ..self
        }
    }

    /// Render this error against `args`, where the mode is the value of the
    /// `-m`/`--mode` option.
    ///
    /// # Arguments
    ///
    /// * `args` - The argument list the mode came from, without the program
    ///   name — as [`crate::diagnostics::operands`] returns it, since the other
    ///   renderer here takes a positional index into the same list.
    /// * `mode` - The whole mode operand.
    /// * `clause_start` - Where the clause that failed begins inside `mode`,
    ///   since a mode is parsed one comma-separated clause at a time.
    /// * `message` - The headline, already localized.
    ///
    /// # Returns
    ///
    /// `false` when the mode cannot be found among the arguments, in which case
    /// the caller should fall back to the plain one-line message.
    pub fn render_mode_value(
        &self,
        args: &[OsString],
        mode: &str,
        clause_start: usize,
        message: &str,
    ) -> bool {
        let (label, help) = self.describe();
        let snapshot = crate::diagnostics::Snapshot::new(args);
        let range = self.clause_span(clause_start);
        if !mode.chars().any(char::is_control) && !message.chars().any(char::is_control) {
            return snapshot.render_option_value(
                mode,
                Some('m'),
                Some("mode"),
                range,
                message,
                label.as_deref(),
                help.as_deref(),
            );
        }

        let Some(index) = snapshot.index_of_value(mode, Some('m'), Some("mode")) else {
            return false;
        };
        let (Some(prefix), Some(fault), Some(suffix)) = (
            mode.get(..range.start),
            mode.get(range.clone()),
            mode.get(range.end..),
        ) else {
            return false;
        };
        let escaped_prefix = escape_control_chars(prefix);
        let escaped_fault = escape_control_chars(fault);
        let escaped_mode = format!(
            "{escaped_prefix}{escaped_fault}{}",
            escape_control_chars(suffix)
        );
        let escaped_range = escaped_prefix.len()..escaped_prefix.len() + escaped_fault.len();

        let Some(arg) = args[index].to_str() else {
            return false;
        };
        let Some(arg_prefix) = arg.strip_suffix(mode) else {
            return false;
        };
        let mut escaped_args = args.to_vec();
        escaped_args[index] = format!("{arg_prefix}{escaped_mode}").into();

        crate::diagnostics::Snapshot::new(&escaped_args).render_inside_at(
            index,
            &escaped_mode,
            escaped_range,
            &escape_control_chars(message),
            label.as_deref(),
            help.as_deref(),
        )
    }

    /// Render this error against `args`, with the argument carrying the mode
    /// already located by the caller.
    ///
    /// # Arguments
    ///
    /// * `args` - The argument list the mode came from, without the program
    ///   name.
    /// * `index` - Position of the argument carrying the mode inside `args`.
    /// * `mode` - The mode as it appears in that argument.
    /// * `clause_start` - Where the clause that failed begins inside `mode`,
    ///   since a mode is parsed one comma-separated clause at a time.
    /// * `message` - The headline, already localized.
    ///
    /// # Returns
    ///
    /// `false` when nothing could be rendered, in which case the caller should
    /// fall back to the plain one-line message.
    pub fn render_at(
        &self,
        args: &[OsString],
        index: usize,
        mode: &str,
        clause_start: usize,
        message: &str,
    ) -> bool {
        let (label, help) = self.describe();
        crate::diagnostics::Snapshot::new(args).render_inside_at(
            index,
            mode,
            self.clause_span(clause_start),
            message,
            label.as_deref(),
            help.as_deref(),
        )
    }

    /// The caret label for this error, translated, and the advice that goes
    /// under it.
    ///
    /// Labelled only where a label would add to the message, per the
    /// convention in [`crate::diagnostics`].
    fn describe(&self) -> (Option<String>, Option<String>) {
        let label = match self.kind {
            // The message already names the expected operators.
            ModeErrorKind::InvalidOperator => None,
            ModeErrorKind::MissingOperator => Some("mode-diag-label-missing-operator"),
            ModeErrorKind::InvalidNumber => Some("mode-diag-label-invalid-number"),
        };
        (
            label.map(|label| translate!(label)),
            Some(translate!("mode-diag-help-syntax")),
        )
    }

    /// Where this error sits inside the whole mode, given where the clause it
    /// was raised in begins.
    fn clause_span(&self, clause_start: usize) -> Range<usize> {
        clause_start + self.span.start..clause_start + self.span.end
    }
}

pub fn parse_numeric(fperm: u32, mode: &str, considering_dir: bool) -> Result<u32, ModeError> {
    let original = mode;
    let (op, pos) = parse_op(mode).map_or_else(|_| (None, 0), |(op, pos)| (Some(op), pos));
    let mode = &mode[pos..];
    let change = if mode.is_empty() {
        0
    } else {
        u32::from_str_radix(mode, 8).map_err(|e| {
            ModeError::new(
                e.to_string(),
                pos..original.len(),
                ModeErrorKind::InvalidNumber,
            )
        })?
    };
    if change > 0o7777 {
        Err(ModeError::new(
            format!("mode is too large ({change:o} > 7777)"),
            0..original.len(),
            ModeErrorKind::InvalidNumber,
        ))
    } else {
        Ok(match op {
            Some('+') => fperm | change,
            Some('-') => fperm & !change,
            // If this is a directory, we keep the setgid and setuid bits,
            // unless the mode contains 5 or more octal digits or the mode is "="
            None if considering_dir && mode.len() < 5 => change | (fperm & (0o4000 | 0o2000)),
            None | Some('=') => change,
            Some(_) => unreachable!(),
        })
    }
}

pub fn parse_symbolic(
    mut fperm: u32,
    mode: &str,
    umask: u32,
    considering_dir: bool,
) -> Result<u32, ModeError> {
    let original = mode;
    // Everything below is a suffix of `original`, so how much is left is also
    // where we are.
    let at = |rest: &str| original.len() - rest.len();

    let (mask, pos) = parse_levels(mode);
    if pos == mode.len() {
        // Who the clause applies to, and then nothing: no operator followed.
        return Err(ModeError::new(
            format!("invalid mode ({mode})"),
            0..mode.len(),
            ModeErrorKind::MissingOperator,
        ));
    }
    let respect_umask = pos == 0;
    let mut mode = &mode[pos..];
    while !mode.is_empty() {
        let (op, pos) = parse_op(mode).map_err(|err| err.shift(at(mode)))?;
        mode = &mode[pos..];
        let (mut srwx, pos) = parse_change(mode, fperm, considering_dir);
        if respect_umask {
            srwx &= !umask;
        }
        mode = &mode[pos..];
        match op {
            '+' => fperm |= srwx & mask,
            '-' => fperm &= !(srwx & mask),
            '=' => {
                if considering_dir {
                    // keep the setgid and setuid bits for directories
                    srwx |= fperm & (0o4000 | 0o2000);
                }
                fperm = (fperm & !mask) | (srwx & mask);
            }
            _ => unreachable!(),
        }
    }
    Ok(fperm)
}

fn parse_levels(mode: &str) -> (u32, usize) {
    let mut mask = 0;
    let mut pos = 0;
    for ch in mode.chars() {
        mask |= match ch {
            'u' => 0o4700,
            'g' => 0o2070,
            'o' => 0o1007,
            'a' => 0o7777,
            _ => break,
        };
        pos += 1;
    }
    if pos == 0 {
        mask = 0o7777; // default to 'a'
    }
    (mask, pos)
}

fn parse_op(mode: &str) -> Result<(char, usize), ModeError> {
    let Some(ch) = mode.chars().next() else {
        return Err(ModeError::new(
            translate!("mode-error-unexpected-end"),
            0..0,
            ModeErrorKind::MissingOperator,
        ));
    };
    match ch {
        '+' | '-' | '=' => Ok((ch, 1)),
        _ => Err(ModeError::new(
            translate!("mode-error-invalid-operator", "operator" => ch),
            0..ch.len_utf8(),
            ModeErrorKind::InvalidOperator,
        )),
    }
}

fn parse_change(mode: &str, fperm: u32, considering_dir: bool) -> (u32, usize) {
    let mut srwx = 0;
    let mut pos = 0;
    for ch in mode.chars() {
        match ch {
            'r' => srwx |= 0o444,
            'w' => srwx |= 0o222,
            'x' => srwx |= 0o111,
            'X' => {
                if considering_dir || (fperm & 0o0111) != 0 {
                    srwx |= 0o111;
                }
            }
            's' => srwx |= 0o4000 | 0o2000,
            't' => srwx |= 0o1000,
            'u' => srwx = (fperm & 0o700) | ((fperm >> 3) & 0o070) | ((fperm >> 6) & 0o007),
            'g' => srwx = ((fperm << 3) & 0o700) | (fperm & 0o070) | ((fperm >> 3) & 0o007),
            'o' => srwx = ((fperm << 6) & 0o700) | ((fperm << 3) & 0o070) | (fperm & 0o007),
            _ => break,
        }
        if ch == 'u' || ch == 'g' || ch == 'o' {
            // symbolic modes only allows perms to be a single letter of 'ugo'
            // therefore this must either be the first char or it is unexpected
            if pos != 0 {
                break;
            }
            pos = 1;
            break;
        }
        pos += 1;
    }
    if pos == 0 {
        srwx = 0;
    }
    (srwx, pos)
}

/// Modify a file mode based on a user-supplied string.
/// Supports comma-separated mode strings like "ug+rwX,o+rX" (same as chmod).
pub fn parse_chmod(
    current_mode: u32,
    mode_string: &str,
    considering_dir: bool,
    umask: u32,
) -> Result<u32, ModeError> {
    let mut new_mode: u32 = current_mode;

    // Split by commas and process each mode part sequentially
    let mut offset = 0;
    for mode_part in mode_string.split(',') {
        let start = offset;
        // Past the part and the comma that followed it.
        offset += mode_part.len() + 1;

        if mode_part.is_empty() {
            continue;
        }

        new_mode = if mode_part.chars().any(|c| c.is_ascii_digit()) {
            parse_numeric(new_mode, mode_part, considering_dir)
        } else {
            parse_symbolic(new_mode, mode_part, umask, considering_dir)
        }
        .map_err(|err| err.shift(start))?;
    }

    Ok(new_mode)
}

/// Takes a user-supplied string and tries to parse to u32 mode bitmask.
pub fn parse(mode_string: &str, considering_dir: bool, umask: u32) -> Result<u32, ModeError> {
    parse_chmod(0, mode_string, considering_dir, umask)
}

#[cfg(unix)]
static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
thread_local! {
    /// The umask set by a [`with_umask`] running on this thread, which holds
    /// `UMASK_LOCK`.
    static HELD_UMASK: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(unix)]
fn lock_umask() -> std::sync::MutexGuard<'static, ()> {
    UMASK_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn get_umask() -> u32 {
    // There's no portable way to read the umask without changing it.
    // We have to replace it and then quickly set it back, hopefully before
    // some other thread is affected.
    // On modern Linux kernels the current umask could instead be read
    // from /proc/self/status. But that's a lot of work.
    #[cfg(unix)]
    {
        use rustix::fs::Mode;
        use rustix::process::umask;
        if let Some(mask) = HELD_UMASK.get() {
            return mask;
        }
        let _lock = lock_umask();

        let mask = umask(Mode::empty());
        let _ = umask(mask);
        mask.bits() as u32
    }

    #[cfg(windows)]
    {
        // SAFETY: umask always succeeds and doesn't operate on memory. Races are
        // possible but it can't violate Rust's guarantees.
        let mask = unsafe { umask(0) };
        unsafe { umask(mask) };
        mask as u32
    }

    // WASI has no umask; return a typical default (022).
    #[cfg(not(any(unix, windows)))]
    {
        0o022
    }
}

#[cfg(unix)]
struct UmaskGuard {
    previous: rustix::fs::Mode,
    held: Option<u32>,
}

#[cfg(unix)]
impl UmaskGuard {
    fn set(mask: u32) -> Self {
        // `rustix::fs::RawMode` is u16 on some targets and u32 on others.
        let mode = rustix::fs::Mode::from_bits_truncate(mask as rustix::fs::RawMode);
        Self {
            previous: rustix::process::umask(mode),
            held: HELD_UMASK.replace(Some(mask & 0o777)),
        }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        rustix::process::umask(self.previous);
        HELD_UMASK.set(self.held);
    }
}

/// Run an operation with a temporary process umask.
///
/// The previous umask is restored when the operation returns or unwinds.
/// Calls through this module are serialized because the umask is process-wide.
/// They nest: inside `operation`, [`get_umask`] returns `mask`, and `with_umask`
/// can be called again. Other threads wait until `operation` returns, so it
/// must not wait for one of them.
#[cfg(unix)]
pub fn with_umask<T>(mask: u32, operation: impl FnOnce() -> T) -> T {
    // Only the outermost call on this thread takes the lock.
    let _lock = HELD_UMASK.get().is_none().then(lock_umask);
    let _guard = UmaskGuard::set(mask);
    operation()
}

/// Create or open a file with an explicit final creation mode.
///
/// `umask` is the process umask the declaration is evaluated against. The
/// operation runs with a zeroed umask and the computed final mode, so the
/// result does not depend on ambient umask changes or the caller forgetting to
/// pass the current value. When the target already exists, the open flags
/// decide whether it is truncated or rejected, but its mode is left unchanged.
///
/// The declared mode is validated with [`checked_file_creation_mode`], so
/// setuid and setgid cannot be introduced by a regular file creation.
#[cfg(unix)]
pub fn open_with_creation_mode(
    mut options: OpenOptions,
    path: &Path,
    declared_mode: u32,
    umask: u32,
) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mode = checked_file_creation_mode(declared_mode, umask)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    options.mode(mode);
    with_umask(0, || options.open(path))
}

/// Create a directory with an explicit final creation mode.
///
/// The declared mode may contain any Unix mode bits, including setgid and
/// sticky bits, because they have directory-specific meaning. As with
/// [`open_with_creation_mode`], the operation atomically uses the computed
/// final mode instead of depending on ambient umask changes.
#[cfg(unix)]
pub fn create_dir_with_creation_mode(
    builder: &mut DirBuilder,
    path: &Path,
    declared_mode: u32,
    umask: u32,
) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let mode = checked_creation_mode(declared_mode, umask)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    builder.mode(mode);
    with_umask(0, || builder.create(path))
}

#[cfg(test)]
mod tests {

    use super::{
        CreationModeError, creation_mode, creation_mode_for_target, checked_creation_mode,
        checked_file_creation_mode, parse, parse_chmod,
    };

    #[test]
    fn test_chmod_symbolic_modes() {
        assert_eq!(parse_chmod(0o666, "u+x", false, 0).unwrap(), 0o766);
        assert_eq!(parse_chmod(0o666, "+x", false, 0).unwrap(), 0o777);
        assert_eq!(parse_chmod(0o666, "a-w", false, 0).unwrap(), 0o444);
        assert_eq!(parse_chmod(0o666, "g-r", false, 0).unwrap(), 0o626);
    }

    #[test]
    fn test_chmod_numeric_modes() {
        assert_eq!(parse_chmod(0o666, "644", false, 0).unwrap(), 0o644);
        assert_eq!(parse_chmod(0o666, "+100", false, 0).unwrap(), 0o766);
        assert_eq!(parse_chmod(0o666, "-4", false, 0).unwrap(), 0o662);
    }

    #[test]
    fn test_parse_numeric_mode() {
        // Simple numeric mode
        assert_eq!(parse("644", false, 0).unwrap(), 0o644);
        assert_eq!(parse("755", false, 0).unwrap(), 0o755);
        assert_eq!(parse("777", false, 0).unwrap(), 0o777);
        assert_eq!(parse("600", false, 0).unwrap(), 0o600);
    }

    #[test]
    fn test_parse_numeric_mode_with_operator() {
        // Numeric mode with + operator
        assert_eq!(parse("+100", false, 0).unwrap(), 0o100);
        assert_eq!(parse("+644", false, 0).unwrap(), 0o644);

        // Numeric mode with - operator (starting from 0, so nothing to remove)
        assert_eq!(parse("-4", false, 0).unwrap(), 0);
        // But if we first set a mode, then remove bits
        assert_eq!(parse("644,-4", false, 0).unwrap(), 0o640);
    }

    #[test]
    fn test_parse_symbolic_mode() {
        // Simple symbolic modes
        assert_eq!(parse("u+x", false, 0).unwrap(), 0o100);
        assert_eq!(parse("g+w", false, 0).unwrap(), 0o020);
        assert_eq!(parse("o+r", false, 0).unwrap(), 0o004);
        assert_eq!(parse("a+x", false, 0).unwrap(), 0o111);
    }

    #[test]
    fn test_parse_symbolic_mode_multiple_permissions() {
        // Multiple permissions in one mode
        assert_eq!(parse("u+rw", false, 0).unwrap(), 0o600);
        assert_eq!(parse("ug+rwx", false, 0).unwrap(), 0o770);
        assert_eq!(parse("a+rwx", false, 0).unwrap(), 0o777);
    }

    #[test]
    fn test_parse_comma_separated_modes() {
        // Comma-separated mode strings (as mentioned in the doc comment)
        assert_eq!(parse("ug+rwX,o+rX", false, 0).unwrap(), 0o664);
        assert_eq!(parse("u+rwx,g+rx,o+r", false, 0).unwrap(), 0o754);
        assert_eq!(parse("u+w,g+w,o+w", false, 0).unwrap(), 0o222);
    }

    #[test]
    fn test_parse_rejects_whitespace() {
        for mode in [
            " 644",
            "644 ",
            "+ 644",
            "   ",
            "u+rw, g+rw, o+r",
            " u+x , g+x ",
            "u+x, +755",
            "u+x, ,g+w",
        ] {
            assert!(
                parse(mode, false, 0).is_err(),
                "{mode:?} should be rejected"
            );
        }
    }

    #[test]
    fn test_parse_mixed_numeric_and_symbolic() {
        // Mix of numeric and symbolic modes
        assert_eq!(parse("644,u+x", false, 0).unwrap(), 0o744);
        assert_eq!(parse("u+rw,755", false, 0).unwrap(), 0o755);
    }

    #[test]
    fn test_parse_empty_string() {
        // Empty string should return 0
        assert_eq!(parse("", false, 0).unwrap(), 0);
        assert_eq!(parse(",,", false, 0).unwrap(), 0);
    }

    #[test]
    fn test_parse_with_umask() {
        // Test with umask (affects symbolic modes when no level is specified)
        let umask = 0o022;
        assert_eq!(parse("+w", false, umask).unwrap(), 0o200);
        // The umask should be respected for symbolic modes without explicit level
    }

    #[test]
    fn test_creation_mode_boundaries() {
        assert_eq!(creation_mode(0o666, 0), 0o666);
        assert_eq!(creation_mode(0o666, 0o777), 0);
        assert_eq!(creation_mode(0o777, 0o777), 0);

        // Umask bits do not remove bits that are not set in it, so an explicit
        // setuid declaration survives an ordinary umask and an all-permission
        // umask alike.
        assert_eq!(creation_mode(0o4755, 0o022), 0o4755);
        assert_eq!(creation_mode(0o4755, 0o777), 0o4000);

        // A full twelve-bit mask is applied just as the kernel applies it.
        assert_eq!(creation_mode(0o7777, 0o7777), 0);
        assert_eq!(creation_mode(0o4755, 0o7777), 0);
    }

    #[test]
    fn test_creation_mode_for_existing_target() {
        assert_eq!(creation_mode_for_target(0o600, 0o022, Some(0o644)), 0o644);
        assert_eq!(creation_mode_for_target(0o600, 0o022, None), 0o600);
        // The final result can never contain more than the declared mode when
        // the target does not exist.
        assert_eq!(creation_mode(0o644, 0) & !0o644, 0);
    }

    #[test]
    fn test_checked_creation_mode_rejects_over_declaration() {
        assert_eq!(checked_creation_mode(0o644, 0o022), Ok(0o644));
        assert_eq!(
            checked_creation_mode(0o10_0644, 0o022),
            Err(CreationModeError::ModeOutOfRange(0o10_0644))
        );
    }

    #[test]
    fn test_checked_file_creation_mode_rejects_privileged_bits() {
        assert_eq!(checked_file_creation_mode(0o644, 0o022), Ok(0o644));
        assert_eq!(
            checked_file_creation_mode(0o4755, 0o022),
            Err(CreationModeError::PrivilegedRegularFile(0o4755))
        );
        assert_eq!(
            checked_file_creation_mode(0o2755, 0o022),
            Err(CreationModeError::PrivilegedRegularFile(0o2755))
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_open_with_creation_mode_keeps_existing_mode() {
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("existing");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        let mut file =
            super::open_with_creation_mode(options, &path, 0o600, 0o022).unwrap();
        file.write_all(b"new").unwrap();
        drop(file);

        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o644);

        let new_path = dir.path().join("new");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        super::open_with_creation_mode(options, &new_path, 0o600, 0o022).unwrap();
        assert_eq!(fs::metadata(&new_path).unwrap().mode() & 0o7777, 0o600);
    }

    #[test]
    fn test_creation_mode_performance() {
        let start = std::time::Instant::now();
        let mut mode = 0u32;
        for _ in 0..100_000 {
            mode = std::hint::black_box(creation_mode(
                std::hint::black_box(0o4755),
                std::hint::black_box(0o022),
            ));
        }
        assert_eq!(mode, 0o4755);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(100),
            "100k creation mode calculations took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn test_parse_considering_dir() {
        // Test directory vs file mode differences
        // For directories, X (capital X) should add execute permission
        assert_eq!(parse("a+X", true, 0).unwrap(), 0o111);
        // For files without execute, X should not add execute
        assert_eq!(parse("a+X", false, 0).unwrap(), 0o000);

        // Numeric modes for directories preserve setuid/setgid bits
        assert_eq!(parse("755", true, 0).unwrap(), 0o755);
    }

    #[test]
    fn test_parse_invalid_modes() {
        // Invalid numeric mode (too large)
        assert!(parse("10000", false, 0).is_err());

        // Invalid operator
        assert!(parse("u*rw", false, 0).is_err());

        // Invalid symbolic mode
        assert!(parse("invalid", false, 0).is_err());
    }

    #[test]
    fn test_parse_complex_combinations() {
        // Complex real-world examples
        assert_eq!(parse("u=rwx,g=rx,o=r", false, 0).unwrap(), 0o754);
        // To test removal, we need to first set permissions, then remove them
        assert_eq!(parse("644,a-w", false, 0).unwrap(), 0o444);
        assert_eq!(parse("644,g-r", false, 0).unwrap(), 0o604);
    }

    #[test]
    fn test_parse_sequential_application() {
        // Test that comma-separated modes are applied sequentially
        // First set to 644, then add execute for user
        assert_eq!(parse("644,u+x", false, 0).unwrap(), 0o744);

        // First add user write, then set to 755 (should override)
        assert_eq!(parse("u+w,755", false, 0).unwrap(), 0o755);
    }

    /// Reads the umask without going through the helpers under test.
    #[cfg(unix)]
    fn raw_umask() -> u32 {
        let mask = rustix::process::umask(rustix::fs::Mode::empty());
        rustix::process::umask(mask);
        mask.bits() as u32
    }

    #[cfg(unix)]
    #[test]
    fn test_with_umask_sets_and_restores_mask() {
        let before = super::get_umask();
        assert_eq!(super::with_umask(0o027, raw_umask), 0o027);
        assert_eq!(super::get_umask(), before);
    }

    #[cfg(unix)]
    #[test]
    fn test_with_umask_nests() {
        let before = super::get_umask();
        super::with_umask(0o027, || {
            assert_eq!(super::get_umask(), 0o027);
            assert_eq!(super::with_umask(0o077, raw_umask), 0o077);
            assert_eq!(raw_umask(), 0o027);
        });
        assert_eq!(super::get_umask(), before);
    }
}
