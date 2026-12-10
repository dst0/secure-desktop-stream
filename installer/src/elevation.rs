//! Zero-copy-paste privilege elevation helpers (pkexec, sudo -n / -S, macOS osascript,
//! Windows UAC RunAs, and 1-click Terminal launcher scripts) with ephemeral secret wiping.

use crate::installer_ops::ProgressEmitter;
use crate::platform::{command_exists, current_os};
use crate::validation::shell_single_quote;
use std::env;
use std::fmt;
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{compiler_fence, Ordering};

fn wipe_vec_capacity_volatile(v: &mut Vec<u8>) {
    let cap = v.capacity();
    if cap == 0 {
        return;
    }
    let ptr = v.as_mut_ptr();
    // SAFETY: `v` owns `cap > 0` contiguous allocated bytes starting at `ptr`.
    // Volatile `u8` writes overwrite both initialized bytes (`0..len`) and spare capacity
    // (`len..cap`) without reading uninitialized memory.
    unsafe {
        for offset in 0..cap {
            std::ptr::write_volatile(ptr.add(offset), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
    black_box(ptr);
}

/// Wipes a `Vec<u8>`'s entire allocated buffer (`0..v.capacity()`, including spare capacity)
/// using volatile byte writes before `clear()` and `shrink_to_fit()`.
pub fn zeroize_bytes(v: &mut Vec<u8>) {
    if v.capacity() == 0 {
        return;
    }
    wipe_vec_capacity_volatile(v);
    v.clear();
    v.shrink_to_fit();
}

/// Wipes a `String`'s UTF-8 buffer and spare capacity (`0..s.capacity()`, even when `s.is_empty()`
/// and `s.capacity() > 0`) using volatile byte writes before `clear()` and `shrink_to_fit()`.
pub fn zeroize_string(s: &mut String) {
    if s.capacity() == 0 {
        return;
    }
    // SAFETY: zeroing all allocated bytes and clearing to length 0 preserves UTF-8 invariants.
    let vec = unsafe { s.as_mut_vec() };
    zeroize_bytes(vec);
}

/// Ephemeral sudo password wrapper: non-Clone, non-Serialize, redacted in Debug, wiped on Drop.
pub struct SudoSecret {
    bytes: Vec<u8>,
}

impl SudoSecret {
    /// Moves `raw` into an ephemeral secret buffer and immediately wipes `raw` in memory.
    pub fn from_owned(mut raw: String) -> Option<Self> {
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            zeroize_string(&mut raw);
            return None;
        }
        let bytes = trimmed.as_bytes().to_vec();
        zeroize_string(&mut raw);
        Some(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for SudoSecret {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for SudoSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SudoSecret([REDACTED])")
    }
}

#[derive(Debug, Clone)]
pub struct ElevationOutcome {
    pub applied: bool,
    pub needs_sudo_prompt: bool,
    pub auth_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DqFrame {
    CmdSub { paren_depth: usize },
    SingleQuote,
    DoubleQuote,
}

fn is_shell_ws_or_continuation(bytes: &[u8], idx: usize) -> Option<usize> {
    match bytes.get(idx).copied() {
        Some(b' ' | b'\t') => Some(1),
        Some(b'\\') if bytes.get(idx + 1) == Some(&b'\n') => Some(2),
        _ => None,
    }
}

fn skip_inline_ws_and_continuations(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(step) = is_shell_ws_or_continuation(bytes, idx) {
        idx += step;
    }
    idx
}

fn is_kw_boundary(bytes: &[u8], idx: usize) -> bool {
    is_shell_ws_or_continuation(bytes, idx).is_some()
        || matches!(bytes.get(idx), Some(b'\n' | b';' | b'('))
}

/// Strips leading `sudo` / `sudo -n` / `sudo --` prefixes at command boundaries (`&&`, `||`, `|`,
/// `;`, `$(`, `(`, `{`, `!`, `if`, `then`, `else`, `elif`, `do`, `while`, `until`, and newlines)
/// while honoring backslash escapes and `$(...)` nesting inside double quotes.
pub fn strip_sudo_prefixes(cmd: &str) -> String {
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len());
    let mut i = 0usize;
    let mut at_cmd_pos = true;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut dq_stack: Vec<DqFrame> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            let ch = cmd[i..].chars().next().unwrap();
            out.push(ch);
            if b == b'\'' {
                in_sq = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if in_dq {
            match dq_stack.last_mut() {
                None => {
                    if b == b'\\' && i + 1 < bytes.len() {
                        out.push('\\');
                        i += 1;
                        let next = cmd[i..].chars().next().unwrap();
                        out.push(next);
                        i += next.len_utf8();
                    } else if cmd[i..].starts_with("$(") {
                        out.push_str("$(");
                        i += 2;
                        dq_stack.push(DqFrame::CmdSub { paren_depth: 1 });
                    } else if b == b'"' {
                        out.push('"');
                        i += 1;
                        in_dq = false;
                    } else {
                        let ch = cmd[i..].chars().next().unwrap();
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                }
                Some(DqFrame::SingleQuote) => {
                    let ch = cmd[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if b == b'\'' {
                        dq_stack.pop();
                    }
                }
                Some(DqFrame::DoubleQuote) => {
                    if b == b'\\' && i + 1 < bytes.len() {
                        out.push('\\');
                        i += 1;
                        let next = cmd[i..].chars().next().unwrap();
                        out.push(next);
                        i += next.len_utf8();
                    } else if cmd[i..].starts_with("$(") {
                        out.push_str("$(");
                        i += 2;
                        dq_stack.push(DqFrame::CmdSub { paren_depth: 1 });
                    } else if b == b'"' {
                        out.push('"');
                        i += 1;
                        dq_stack.pop();
                    } else {
                        let ch = cmd[i..].chars().next().unwrap();
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                }
                Some(DqFrame::CmdSub { paren_depth }) => {
                    if b == b'\\' && i + 1 < bytes.len() {
                        out.push('\\');
                        i += 1;
                        let next = cmd[i..].chars().next().unwrap();
                        out.push(next);
                        i += next.len_utf8();
                    } else if b == b'\'' {
                        out.push('\'');
                        i += 1;
                        dq_stack.push(DqFrame::SingleQuote);
                    } else if b == b'"' {
                        out.push('"');
                        i += 1;
                        dq_stack.push(DqFrame::DoubleQuote);
                    } else if cmd[i..].starts_with("$(") {
                        out.push_str("$(");
                        i += 2;
                        *paren_depth += 1;
                    } else if b == b'(' {
                        out.push('(');
                        i += 1;
                        *paren_depth += 1;
                    } else if b == b')' {
                        out.push(')');
                        i += 1;
                        *paren_depth -= 1;
                        if *paren_depth == 0 {
                            dq_stack.pop();
                        }
                    } else {
                        let ch = cmd[i..].chars().next().unwrap();
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                }
            }
            continue;
        }

        if at_cmd_pos {
            if b == b' ' || b == b'\t' {
                if !out.is_empty() && !out.ends_with([' ', '\t', '\n']) {
                    out.push(' ');
                }
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    i += 1;
                }
                continue;
            }
            if b == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
                out.push_str("\\\n");
                i += 2;
                continue;
            }
            if b == b'(' {
                out.push('(');
                i += 1;
                continue;
            }
            if b == b'{'
                && (is_shell_ws_or_continuation(bytes, i + 1).is_some()
                    || bytes.get(i + 1) == Some(&b'\n'))
            {
                out.push('{');
                i += 1;
                continue;
            }
            if b == b'!'
                && (is_shell_ws_or_continuation(bytes, i + 1).is_some()
                    || matches!(bytes.get(i + 1), Some(b'\n' | b'(')))
            {
                out.push('!');
                i += 1;
                continue;
            }

            let rest = &cmd[i..];
            if let Some(kw) = ["if", "then", "else", "elif", "do", "while", "until"]
                .into_iter()
                .find(|kw| rest.starts_with(kw) && is_kw_boundary(rest.as_bytes(), kw.len()))
            {
                out.push_str(kw);
                i += kw.len();
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    out.push(bytes[i] as char);
                    i += 1;
                }
                at_cmd_pos = true;
                continue;
            }

            if rest.starts_with("sudo") && is_shell_ws_or_continuation(rest.as_bytes(), 4).is_some()
            {
                i = skip_inline_ws_and_continuations(bytes, i + 4);
                if cmd[i..].starts_with("-n") && is_shell_ws_or_continuation(bytes, i + 2).is_some()
                {
                    i = skip_inline_ws_and_continuations(bytes, i + 2);
                }
                if cmd[i..].starts_with("--") && is_shell_ws_or_continuation(bytes, i + 2).is_some()
                {
                    i = skip_inline_ws_and_continuations(bytes, i + 2);
                }
                at_cmd_pos = false;
                continue;
            }

            at_cmd_pos = false;
        }

        if b == b'\\' {
            out.push('\\');
            i += 1;
            if i < bytes.len() {
                let next = cmd[i..].chars().next().unwrap();
                out.push(next);
                i += next.len_utf8();
            }
        } else if b == b'\'' {
            in_sq = true;
            out.push('\'');
            i += 1;
        } else if b == b'"' {
            in_dq = true;
            dq_stack.clear();
            out.push('"');
            i += 1;
        } else if cmd[i..].starts_with("&&") || cmd[i..].starts_with("||") {
            out.push_str(&cmd[i..i + 2]);
            i += 2;
            at_cmd_pos = true;
        } else if cmd[i..].starts_with("$(") {
            out.push_str("$(");
            i += 2;
            at_cmd_pos = true;
        } else if b == b'|' || b == b';' || b == b'\n' {
            out.push(b as char);
            i += 1;
            at_cmd_pos = true;
        } else {
            let ch = cmd[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out.trim().to_string()
}

/// Validates a POSIX login username strictly before embedding it in root helper scripts.
pub fn is_valid_unix_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Renders a self-contained root bash script (`apply-root.sh`) from elevated commands.
/// Preserves the non-root target user and staging HOME even under `pkexec` or `sudo -H`.
pub fn render_root_apply_script(
    target_user: Option<&str>,
    target_home: Option<&str>,
    elevated_commands: &[String],
) -> String {
    let mut s = String::from("#!/usr/bin/env bash\nset -euo pipefail\n");
    if let Some(u) = target_user.filter(|u| is_valid_unix_user(u)) {
        s.push_str(&format!("SDS_TARGET_USER={}\n", shell_single_quote(u)));
    } else {
        s.push_str("SDS_TARGET_USER=\"${SUDO_USER:-$(id -un \"${PKEXEC_UID:-$(id -u)}\")}\"\n");
    }
    if let Some(h) = target_home.filter(|h| !h.is_empty() && !h.contains('\n') && !h.contains('\0'))
    {
        s.push_str(&format!("SDS_TARGET_HOME={}\n", shell_single_quote(h)));
    } else {
        s.push_str("SDS_TARGET_HOME=\"$(getent passwd \"$SDS_TARGET_USER\" | cut -d: -f6)\"\n");
        s.push_str("[ -n \"$SDS_TARGET_HOME\" ] || SDS_TARGET_HOME=\"$HOME\"\n");
    }
    s.push('\n');

    for raw in elevated_commands {
        let cleaned = strip_sudo_prefixes(raw)
            .replace("$USER", "$SDS_TARGET_USER")
            .replace(
                "\"$HOME/.local/share/sds-installer-stage/",
                "\"$SDS_TARGET_HOME/.local/share/sds-installer-stage/",
            );
        s.push_str(&cleaned);
        s.push('\n');
    }
    s
}

/// Renders a local 1-click Terminal launcher script running `sudo /bin/bash <script_path>` interactively.
pub fn render_local_terminal_launcher(root_script: &Path) -> String {
    let q_script = shell_single_quote(&root_script.display().to_string());
    format!(
        "#!/usr/bin/env bash\nset -euo pipefail\necho '== Secure Desktop Stream: Executing elevated host setup =='\nsudo /bin/bash {q_script}\necho\necho 'Completed successfully. Press Enter to close...'\nread -r _ || true\n"
    )
}

/// Renders an executable launcher script (`.command` / `.sh` / `.ps1`) that runs `ssh -t` + `sudo` on the remote host.
pub fn render_remote_ssh_terminal_launcher(
    ssh_args: &[String],
    ssh_target: &str,
    remote_cmd: &str,
) -> String {
    let mut interactive_args: Vec<&str> = Vec::new();
    let mut skip_next = false;
    for pair in ssh_args.windows(2) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if pair[0] == "-o" && pair[1].eq_ignore_ascii_case("BatchMode=yes") {
            skip_next = true;
            continue;
        }
        interactive_args.push(pair[0].as_str());
    }
    if !skip_next {
        if let Some(last) = ssh_args.last() {
            interactive_args.push(last.as_str());
        }
    }

    if current_os() == "windows" {
        let mut args_ps = interactive_args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect::<Vec<_>>();
        args_ps.push("'-t'".into());
        args_ps.push("'--'".into());
        args_ps.push(format!("'{}'", ssh_target.replace('\'', "''")));
        args_ps.push(format!("'{}'", remote_cmd.replace('\'', "''")));
        format!(
            "$ErrorActionPreference = 'Stop'\nWrite-Host '== Secure Desktop Stream: Running remote sudo on {} =='\n& ssh @({})\nRead-Host 'Press Enter to close'\n",
            ssh_target.replace('\'', "''"),
            args_ps.join(", ")
        )
    } else {
        let quoted_args = interactive_args
            .iter()
            .map(|a| shell_single_quote(a))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "#!/usr/bin/env bash\nset -euo pipefail\necho '== Secure Desktop Stream: Running remote sudo on {} =='\nssh {quoted_args} -t -- {} {}\necho\necho 'Completed successfully. Press Enter to close...'\nread -r _ || true\n",
            ssh_target.replace('\'', ""),
            shell_single_quote(ssh_target),
            shell_single_quote(remote_cmd)
        )
    }
}

/// Opens a prepared executable launcher script in the OS Terminal application without blocking the GUI.
pub fn launch_terminal_script(launcher_path: &Path) -> Result<String, String> {
    if !launcher_path.is_file() {
        return Err(format!(
            "Terminal launcher script not found: {}",
            launcher_path.display()
        ));
    }
    let os = current_os();
    let path_str = launcher_path
        .to_str()
        .ok_or_else(|| "Non-UTF-8 launcher script path".to_string())?;

    if os == "macos" {
        Command::new("/usr/bin/open")
            .args(["-a", "Terminal", path_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed opening Terminal.app: {e}"))?;
        return Ok(format!("Opened {} in macOS Terminal.app", path_str));
    }
    if os == "windows" {
        let ps_bin = command_exists("pwsh")
            .or_else(|| command_exists("powershell"))
            .unwrap_or_else(|| "powershell.exe".to_string());
        let cmd = render_windows_terminal_command(&ps_bin, launcher_path)?;
        let mut ps_cmd = Command::new(&ps_bin);
        ps_cmd
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::platform::configure_std_cmd_env(&mut ps_cmd);
        ps_cmd
            .spawn()
            .map_err(|e| format!("Failed opening PowerShell terminal: {e}"))?;
        return Ok(format!("Opened {} in PowerShell window", path_str));
    }

    // Linux: try standard GUI terminals cleanly.
    let candidates: &[(&str, &[&str])] = &[
        ("qterminal", &["-e", "bash", path_str]),
        ("x-terminal-emulator", &["-e", "bash", path_str]),
        ("gnome-terminal", &["--", "bash", path_str]),
        ("konsole", &["-e", "bash", path_str]),
        (
            "xfce4-terminal",
            &["-e", &format!("bash {}", shell_single_quote(path_str))],
        ),
        ("xterm", &["-e", "bash", path_str]),
    ];
    for (bin, args) in candidates {
        if command_exists(bin).is_some() {
            Command::new(bin)
                .args(*args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("Failed spawning {bin}: {e}"))?;
            return Ok(format!("Opened {} in {bin}", path_str));
        }
    }
    Err(format!(
        "No Linux GUI terminal emulator found (qterminal/gnome-terminal/konsole/xterm). Run directly: bash {}",
        shell_single_quote(path_str)
    ))
}

fn has_linux_graphical_session() -> bool {
    (env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some())
        && env::var_os("SSH_CONNECTION").is_none()
}

/// Runs a staged local Linux root script cleanly via:
/// 1) `sudo -n /bin/bash <script>` (when no password supplied)
/// 2) `pkexec /bin/bash <script>` (when graphical session + `pkexec` present and no password supplied)
/// 3) `sudo -S -p '' /bin/bash <script>` over stdin pipe (when `SudoSecret` supplied)
pub fn execute_local_linux_root_script(
    script_path: &Path,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> ElevationOutcome {
    let script_str = match script_path.to_str() {
        Some(s) => s,
        None => {
            return ElevationOutcome {
                applied: false,
                needs_sudo_prompt: true,
                auth_error: Some("Non-UTF-8 root script path".into()),
            }
        }
    };

    if let Some(secret) = sudo_pw {
        emit.emit(
            "sudo-local",
            "info",
            "Applying staged root setup via sudo -S stdin pipe",
        );
        return run_cmd_with_sudo_stdin(
            "sudo",
            &["-S", "-p", "", "/bin/bash", script_str],
            secret,
            emit,
        );
    }

    // 1. Try non-interactive sudo -n first
    if let Ok(out) = Command::new("sudo")
        .args(["-n", "/bin/bash", script_str])
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            emit.emit("sudo-local", "ok", "Applied root setup via sudo -n");
            return ElevationOutcome {
                applied: true,
                needs_sudo_prompt: false,
                auth_error: None,
            };
        }
    }

    // 2. Try native Polkit GUI prompt via pkexec when running under a local desktop session
    if has_linux_graphical_session() && command_exists("pkexec").is_some() {
        emit.emit(
            "sudo-local",
            "info",
            "Requesting native OS authorization via pkexec...",
        );
        if let Ok(out) = Command::new("pkexec")
            .args(["/bin/bash", script_str])
            .stdin(Stdio::null())
            .output()
        {
            if out.status.success() {
                emit.emit("sudo-local", "ok", "Applied root setup via pkexec");
                return ElevationOutcome {
                    applied: true,
                    needs_sudo_prompt: false,
                    auth_error: None,
                };
            }
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            emit.emit(
                "sudo-local",
                "warn",
                format!("pkexec did not complete ({}): {}", out.status, err),
            );
            return ElevationOutcome {
                applied: false,
                needs_sudo_prompt: true,
                auth_error: if err.is_empty() {
                    Some("OS authentication canceled or no Polkit agent active".into())
                } else {
                    Some(err)
                },
            };
        }
    }

    ElevationOutcome {
        applied: false,
        needs_sudo_prompt: true,
        auth_error: None,
    }
}

fn run_cmd_with_sudo_stdin(
    program: &str,
    args: &[&str],
    secret: SudoSecret,
    emit: &ProgressEmitter,
) -> ElevationOutcome {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if program == "ssh" {
        crate::platform::configure_std_cmd_env(&mut cmd);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ElevationOutcome {
                applied: false,
                needs_sudo_prompt: true,
                auth_error: Some(format!("Failed spawning {program}: {e}")),
            }
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(secret.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
        drop(stdin);
    }
    drop(secret); // Zeroize immediately once written to pipe

    match child.wait_with_output() {
        Ok(out) if out.status.success() => {
            emit.emit("sudo", "ok", "Elevated root commands completed cleanly");
            ElevationOutcome {
                applied: true,
                needs_sudo_prompt: false,
                auth_error: None,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            emit.emit("sudo", "warn", format!("Elevated run failed: {err}"));
            ElevationOutcome {
                applied: false,
                needs_sudo_prompt: true,
                auth_error: Some(if err.is_empty() {
                    "sudo authentication or execution failed".into()
                } else {
                    err
                }),
            }
        }
        Err(e) => ElevationOutcome {
            applied: false,
            needs_sudo_prompt: true,
            auth_error: Some(format!("Wait on {program} failed: {e}")),
        },
    }
}

/// Runs a remote script or compound command over PQ SSH via `sudo -n` or stdin-piped `sudo -S -p ''`.
pub fn execute_remote_ssh_sudo(
    ssh_args: &[String],
    ssh_target: &str,
    remote_cmd: &str,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> ElevationOutcome {
    let mut full_args: Vec<String> = ssh_args.to_vec();
    full_args.push("-T".into());
    full_args.push("--".into());
    full_args.push(ssh_target.to_string());

    if let Some(secret) = sudo_pw {
        let sudo_s_cmd = format!(
            "sudo -S -p '' /bin/sh -c {}",
            shell_single_quote(remote_cmd)
        );
        full_args.push(sudo_s_cmd);
        let arg_refs: Vec<&str> = full_args.iter().map(String::as_str).collect();
        return run_cmd_with_sudo_stdin("ssh", &arg_refs, secret, emit);
    }

    let sudo_n_cmd = format!("sudo -n /bin/sh -c {}", shell_single_quote(remote_cmd));
    full_args.push(sudo_n_cmd);
    let mut cmd = Command::new("ssh");
    cmd.args(&full_args).stdin(Stdio::null());
    crate::platform::configure_std_cmd_env(&mut cmd);
    match cmd.output() {
        Ok(out) if out.status.success() => {
            emit.emit(
                "sudo-ssh",
                "ok",
                format!("Applied remote sudo on {ssh_target}"),
            );
            ElevationOutcome {
                applied: true,
                needs_sudo_prompt: false,
                auth_error: None,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            emit.emit(
                "sudo-ssh",
                "warn",
                format!("Remote sudo -n needs password or failed on {ssh_target}: {err}"),
            );
            ElevationOutcome {
                applied: false,
                needs_sudo_prompt: true,
                auth_error: None,
            }
        }
        Err(e) => ElevationOutcome {
            applied: false,
            needs_sudo_prompt: true,
            auth_error: Some(format!("Failed spawning ssh for sudo: {e}")),
        },
    }
}

/// Runs a remote `apply-root.sh` file over PQ SSH cleanly (`sudo -n` or stdin-piped `sudo -S -p ''`)
/// without passing passwords on the command line or letting the script compete for stdin.
pub fn execute_remote_ssh_root_script(
    ssh_args: &[String],
    ssh_target: &str,
    remote_script_rel_from_home: &str,
    sudo_pw: Option<SudoSecret>,
    emit: &ProgressEmitter,
) -> ElevationOutcome {
    let script_expr = format!("\"$HOME/{remote_script_rel_from_home}\"");
    let mut full_args: Vec<String> = ssh_args.to_vec();
    full_args.push("-T".into());
    full_args.push("--".into());
    full_args.push(ssh_target.to_string());

    if let Some(secret) = sudo_pw {
        full_args.push(format!("sudo -S -p '' /bin/bash {script_expr}"));
        let arg_refs: Vec<&str> = full_args.iter().map(String::as_str).collect();
        return run_cmd_with_sudo_stdin("ssh", &arg_refs, secret, emit);
    }

    full_args.push(format!("sudo -n /bin/bash {script_expr}"));
    let mut cmd = Command::new("ssh");
    cmd.args(&full_args).stdin(Stdio::null());
    crate::platform::configure_std_cmd_env(&mut cmd);
    match cmd.output() {
        Ok(out) if out.status.success() => {
            emit.emit(
                "sudo-ssh",
                "ok",
                format!("Applied staged root setup on {ssh_target} via sudo -n"),
            );
            ElevationOutcome {
                applied: true,
                needs_sudo_prompt: false,
                auth_error: None,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            emit.emit(
                "sudo-ssh",
                "warn",
                format!("Remote sudo -n requires authentication on {ssh_target}: {err}"),
            );
            ElevationOutcome {
                applied: false,
                needs_sudo_prompt: true,
                auth_error: None,
            }
        }
        Err(e) => ElevationOutcome {
            applied: false,
            needs_sudo_prompt: true,
            auth_error: Some(format!("Failed spawning ssh for remote root script: {e}")),
        },
    }
}

fn validate_windows_ps_and_script(
    ps_bin: &str,
    script_path: &Path,
    kind: &str,
) -> Result<(String, String), String> {
    if ps_bin.trim().is_empty()
        || ps_bin.contains('\r')
        || ps_bin.contains('\n')
        || ps_bin.contains('\0')
    {
        return Err(format!(
            "Refusing {kind} PowerShell executable path containing unsafe characters"
        ));
    }
    let raw = script_path
        .to_str()
        .ok_or_else(|| format!("Non-UTF-8 {kind} script path"))?;
    if raw.contains('"') || raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        return Err(format!(
            "Refusing {kind} script path containing unsafe characters"
        ));
    }
    Ok((ps_bin.replace('\'', "''"), raw.replace('\'', "''")))
}

/// Renders a safe PowerShell `Start-Process` command for opening a `.ps1` script in a new window
/// without `cmd /c start` metacharacter or `%VAR%` expansion risk.
pub fn render_windows_terminal_command(ps_bin: &str, script_path: &Path) -> Result<String, String> {
    let (ps_escaped, path_escaped) =
        validate_windows_ps_and_script(ps_bin, script_path, "launcher")?;
    Ok(format!(
        "$ErrorActionPreference = 'Stop'; Start-Process -FilePath '{ps_escaped}' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','\"{path_escaped}\"')"
    ))
}

/// Renders the elevated PowerShell `Start-Process -Verb RunAs` command with validated UTF-8 path,
/// control-char/quote rejection, and resolved `pwsh` / `powershell` binary parity.
pub fn render_windows_uac_command(ps_bin: &str, script_path: &Path) -> Result<String, String> {
    let (ps_escaped, path_escaped) = validate_windows_ps_and_script(ps_bin, script_path, "UAC")?;
    Ok(format!(
        "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath '{ps_escaped}' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','\"{path_escaped}\"') -Verb RunAs -Wait -PassThru; if ($null -eq $p) {{ exit 1223 }}; exit $p.ExitCode"
    ))
}

/// Renders a 1-click Windows Terminal wrapper (`run-elevated-in-terminal.ps1`) that elevates
/// `script_path` via `Start-Process -Verb RunAs -Wait -PassThru`, prints status, and pauses on Enter.
pub fn render_windows_local_terminal_launcher(
    ps_bin: &str,
    script_path: &Path,
) -> Result<String, String> {
    let (ps_escaped, path_escaped) =
        validate_windows_ps_and_script(ps_bin, script_path, "terminal launcher")?;
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
         Write-Host '== Secure Desktop Stream: Requesting Windows UAC elevation =='\n\
         $exitCode = 1\n\
         try {{\n\
         \x20   $p = Start-Process -FilePath '{ps_escaped}' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','\"{path_escaped}\"') -Verb RunAs -Wait -PassThru\n\
         \x20   if ($null -eq $p) {{\n\
         \x20       Write-Host 'Windows UAC elevation was canceled (exit 1223).' -ForegroundColor Yellow\n\
         \x20       $exitCode = 1223\n\
         \x20   }} elseif ($p.ExitCode -eq 0) {{\n\
         \x20       Write-Host 'Elevated Windows host setup completed successfully.' -ForegroundColor Green\n\
         \x20       $exitCode = 0\n\
         \x20   }} else {{\n\
         \x20       Write-Host \"Elevated Windows host setup failed with exit code $($p.ExitCode).\" -ForegroundColor Red\n\
         \x20       $exitCode = $p.ExitCode\n\
         \x20   }}\n\
         }} catch {{\n\
         \x20   Write-Host \"Windows UAC elevation failed: $($_.Exception.Message)\" -ForegroundColor Red\n\
         \x20   $exitCode = 1223\n\
         }}\n\
         Write-Host ''\n\
         [void](Read-Host 'Press Enter to close')\n\
         exit $exitCode\n"
    ))
}

/// Triggers native Windows UAC (`Start-Process <pwsh|powershell> -Verb RunAs`) for a staged `.ps1` file.
pub fn execute_windows_uac_script(script_path: &Path, emit: &ProgressEmitter) -> ElevationOutcome {
    if let Err(err) = validate_windows_ps_and_script("powershell.exe", script_path, "UAC") {
        return ElevationOutcome {
            applied: false,
            needs_sudo_prompt: false,
            auth_error: Some(err),
        };
    }
    let ps = command_exists("pwsh").or_else(|| command_exists("powershell"));
    let Some(ps_bin) = ps else {
        return ElevationOutcome {
            applied: false,
            needs_sudo_prompt: false,
            auth_error: Some("PowerShell executable not found for UAC elevation".into()),
        };
    };
    let runas_cmd = match render_windows_uac_command(&ps_bin, script_path) {
        Ok(cmd) => cmd,
        Err(err) => {
            return ElevationOutcome {
                applied: false,
                needs_sudo_prompt: false,
                auth_error: Some(err),
            };
        }
    };
    emit.emit("uac-windows", "info", "Requesting Windows UAC elevation...");
    let mut ps_cmd = Command::new(&ps_bin);
    ps_cmd
        .args(["-NoProfile", "-Command", &runas_cmd])
        .stdin(Stdio::null());
    crate::platform::configure_std_cmd_env(&mut ps_cmd);
    match ps_cmd.output() {
        Ok(out) if out.status.success() => {
            emit.emit(
                "uac-windows",
                "ok",
                "Elevated Windows host configuration applied",
            );
            ElevationOutcome {
                applied: true,
                needs_sudo_prompt: false,
                auth_error: None,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            ElevationOutcome {
                applied: false,
                needs_sudo_prompt: false,
                auth_error: Some(if err.is_empty() {
                    "Windows UAC canceled or elevated script failed".into()
                } else {
                    err
                }),
            }
        }
        Err(e) => ElevationOutcome {
            applied: false,
            needs_sudo_prompt: false,
            auth_error: Some(format!("UAC invocation failed: {e}")),
        },
    }
}

/// Atomically swaps a verified macOS `.app` bundle into `/Applications` via AppleScript `with administrator privileges`
/// passing all paths strictly as `argv` items (zero AppleScript string interpolation).
pub fn execute_macos_admin_bundle_swap(
    staged_app: &Path,
    destination: &Path,
    backup: Option<&Path>,
) -> Result<(), String> {
    let staged_str = staged_app
        .to_str()
        .ok_or_else(|| "Non-UTF-8 staged app path".to_string())?;
    let dest_str = destination
        .to_str()
        .ok_or_else(|| "Non-UTF-8 destination app path".to_string())?;
    let bak_str = backup.and_then(|b| b.to_str()).unwrap_or("");

    let script = r#"on run argv
    set stagedPath to item 1 of argv
    set destPath to item 2 of argv
    set bakPath to item 3 of argv
    if bakPath is not "" then
        set shCmd to "/bin/mv -f " & quoted form of destPath & " " & quoted form of bakPath & " && /bin/mv -f " & quoted form of stagedPath & " " & quoted form of destPath
    else
        set shCmd to "/bin/mv -f " & quoted form of stagedPath & " " & quoted form of destPath
    end if
    do shell script shCmd with administrator privileges
end run"#;

    let out = Command::new("/usr/bin/osascript")
        .args(["-e", script, staged_str, dest_str, bak_str])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("Failed invoking macOS administrator prompt: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "macOS administrator installation canceled or failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Returns the filename extension appropriate for a local 1-click Terminal launcher script.
pub fn terminal_launcher_filename(prefix: &str) -> String {
    match current_os() {
        "macos" => format!("{prefix}.command"),
        "windows" => format!("{prefix}.ps1"),
        _ => format!("{prefix}.sh"),
    }
}

/// Normalizes a staging dir path for placing local helper scripts safely.
pub fn ensure_script_path(dir: &Path, filename: &str) -> PathBuf {
    dir.join(filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_string_wipes_spare_capacity_and_empty_with_capacity() {
        let mut s = String::with_capacity(48);
        s.push_str("TopSecretPassword123!");
        // Pop and clear so len == 0 while spare capacity still contains secret bytes
        s.pop();
        s.clear();
        assert!(s.is_empty());
        assert!(s.capacity() >= 21);

        // Verify volatile wipe zeroes every byte in 0..capacity before shrinking
        let vec = unsafe { s.as_mut_vec() };
        let cap = vec.capacity();
        wipe_vec_capacity_volatile(vec);
        let raw_slice = unsafe { std::slice::from_raw_parts(vec.as_ptr(), cap) };
        assert!(raw_slice.iter().all(|&b| b == 0));

        // Verify zeroize_string wipes and shrinks capacity to 0
        let mut s2 = String::with_capacity(64);
        s2.push_str("AnotherSecret999");
        s2.truncate(4);
        zeroize_string(&mut s2);
        assert!(s2.is_empty());
        assert_eq!(s2.capacity(), 0);

        let mut s3 = String::with_capacity(32);
        s3.push_str("ClearedButAllocated");
        s3.clear();
        zeroize_string(&mut s3);
        assert!(s3.is_empty());
        assert_eq!(s3.capacity(), 0);
    }

    #[test]
    fn strip_sudo_prefixes_handles_escapes_keywords_double_dash_and_dq_cmd_sub() {
        assert_eq!(
            strip_sudo_prefixes("sudo -- install -d /opt/sds && sudo -n -- ufw reload"),
            "install -d /opt/sds && ufw reload"
        );
        assert_eq!(
            strip_sudo_prefixes("for f in a b; do sudo -- rm -f \"$f\"; done"),
            "for f in a b; do rm -f \"$f\"; done"
        );
        assert_eq!(
            strip_sudo_prefixes(
                "if ! sudo test -f /a; then (sudo touch /a); elif sudo test -f /b; then { sudo rm -f /b; }; fi"
            ),
            "if ! test -f /a; then (touch /a); elif test -f /b; then { rm -f /b; }; fi"
        );
        assert_eq!(
            strip_sudo_prefixes(
                "echo \\' && sudo a; echo \\\" && sudo b; echo \\; sudo keep \\| sudo keep && sudo c"
            ),
            "echo \\' && a; echo \\\" && b; echo \\; sudo keep \\| sudo keep && c"
        );
        assert_eq!(
            strip_sudo_prefixes(
                "echo \\\\'sq sudo keep' && echo line \\\nsudo_arg && sudo \\\n-- id"
            ),
            "echo \\\\'sq sudo keep' && echo line \\\nsudo_arg && id"
        );
        assert_eq!(
            strip_sudo_prefixes(
                "echo \"$(printf \"inner; sudo keep\" 'sq\"')\" && sudo nft list ruleset"
            ),
            "echo \"$(printf \"inner; sudo keep\" 'sq\"')\" && nft list ruleset"
        );
    }

    #[test]
    fn windows_uac_and_terminal_launcher_validate_paths_and_preserve_ps_bin() {
        let uac = render_windows_uac_command(
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            Path::new(r"C:\Users\user\stage\run-windows-elevated-install.ps1"),
        )
        .unwrap();
        assert!(uac.contains(r"-FilePath 'C:\Program Files\PowerShell\7\pwsh.exe'"));
        assert!(uac.contains("if ($null -eq $p) { exit 1223 }; exit $p.ExitCode"));

        for bad in [
            "bad\"quote.ps1",
            "bad\nline.ps1",
            "bad\rret.ps1",
            "bad\0nul.ps1",
        ] {
            assert!(render_windows_uac_command("pwsh", Path::new(bad)).is_err());
            assert!(render_windows_local_terminal_launcher("pwsh", Path::new(bad)).is_err());
        }
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let non_utf8 = Path::new(OsStr::from_bytes(b"/tmp/bad-\xff.ps1"));
            assert!(render_windows_uac_command("pwsh", non_utf8).is_err());
            assert!(render_windows_local_terminal_launcher("pwsh", non_utf8).is_err());
        }

        let launcher = render_windows_local_terminal_launcher(
            "pwsh.exe",
            Path::new(r"C:\Users\sample\stage\run-windows-elevated-install.ps1"),
        )
        .unwrap();
        assert!(launcher.contains("-Verb RunAs -Wait -PassThru"));
        assert!(launcher.contains("1223"));
        assert!(launcher.contains("$p.ExitCode"));
        assert!(launcher.contains("Read-Host 'Press Enter to close'"));
    }
}
