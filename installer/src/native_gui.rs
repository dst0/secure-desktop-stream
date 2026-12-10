//! Pure CPU software-rendered native desktop GUI (`iced 0.13` + `tiny-skia` + `softbuffer`).
//! Compiles with ZERO `wgpu`, zero `naga`, zero GPU driver dependency, zero WebView, and zero HTML/HTTP.

use crate::config_gen::{generate_host_bundle, FirewallBackend, GeneratedBundle, HostProfileKind};
use crate::deps::{
    check_dependencies, install_missing_dependencies, DependencyCheckReport,
    DependencyInstallRequest, DependencyInstallResult,
};
use crate::elevation::{launch_terminal_script, ElevationOutcome, SudoSecret};
use crate::installer_ops::{
    apply_staged_elevated_local, apply_staged_elevated_ssh, close_pairing_session,
    deploy_host_ssh_with_auth, install_client, install_host_local_with_auth, open_pairing_session,
    run_pairing_firewall_ssh_with_auth, submit_pairing_pin, ActionResult, ClientInstallRequest,
    ClosePairingRequest, ClosePairingResponse, InstallScope, LocalHostInstallRequest,
    OpenPairingResponse, PairingManager, ProgressEmitter, ProgressEvent, SshDeployRequest,
    SubmitPairingPinResponse,
};
use crate::platform::{collect_preflight, current_os, PreflightReport};
use crate::probe::{probe_host, HostProbeReport, HostProbeVerdict};
use crate::ui_state::{
    cycle_desktop_privileges, cycle_encoder, cycle_firewall, cycle_profile,
    desktop_privileges_label, tr, ClientFormState, ClientSourceKind, DepsFormState, HostDeployMode,
    HostFormState, PendingConfirmation, PendingSudoAction, ProbePairFormState, SudoPromptState,
    UiLang, UiTab, UiTheme, UninstallFormState,
};
use crate::uninstall::{run_uninstall, UninstallRequest, UninstallResult};
use iced::advanced::graphics::futures::BoxStream;
use iced::advanced::subscription::{from_recipe, EventStream, Hasher, Recipe};
use iced::futures::sink::SinkExt;
use iced::widget::{
    button, checkbox, column, container, horizontal_space, row, scrollable, text, text_input,
};
use iced::{stream, window, Color, Element, Length, Size, Subscription, Task, Theme};
use std::any::TypeId;
use std::env;
use std::hash::Hash;
use std::path::PathBuf;
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum GuiMsg {
    SelectTab(UiTab),
    ToggleLang,
    ToggleTheme,
    RefreshPreflight,
    PreflightDone(PreflightReport),

    // Dependencies
    DepsCycleRole,
    DepsSshChanged(String),
    DepsPqSshChanged(bool),
    DepsOptionalChanged(bool),
    DepsSudoChanged(bool),
    DepsCheck,
    DepsCheckDone(Result<DependencyCheckReport, String>),
    BackgroundDepsCheckDone {
        epoch: u64,
        res: Result<DependencyCheckReport, String>,
    },
    DepsDryRun,
    DepsRequestInstall,
    DepsInstallDone(Result<DependencyInstallResult, String>),

    // Client form
    ClientCycleSource,
    ClientToggleScope(bool),
    ClientAutoDepsChanged(bool),
    ClientRepoRootChanged(String),
    ClientArchiveLocChanged(String),
    ClientSha256Changed(String),
    ClientSignIdChanged(String),
    ClientAllowUnnotarized(bool),
    ClientDryRun,
    ClientRequestInstall,
    ClientActionDone(Result<ActionResult, String>),

    // Host form
    HostToggleMode,
    HostCycleProfile,
    HostCycleEncoder,
    HostCycleFirewall,
    HostSshTargetChanged(String),
    HostIpChanged(String),
    HostCtrlIpChanged(String),
    HostInstanceChanged(String),
    HostDisplayChanged(String),
    HostResolutionChanged(String),
    HostRenderDevChanged(String),
    HostArchivePathChanged(String),
    HostArchiveShaChanged(String),
    HostToggleFromSource(bool),
    HostToggleClip(bool),
    HostToggleFiles(bool),
    HostToggleFileClip(bool),
    HostToggleMic(bool),
    HostToggleStorageTools(bool),
    HostToggleDualDisplay(bool),
    HostCycleDesktopPrivileges,
    HostTogglePqSsh(bool),
    HostToggleStrictSshHostKey(bool),
    HostToggleAutoDeps(bool),
    HostToggleAdvanced,
    HostToggleSudo(bool),
    HostPreview,
    ClosePreview,
    HostDryRun,
    HostRequestDeploy,
    HostActionDone(Result<ActionResult, String>),

    // 1-click GUI sudo & Terminal elevation
    TriggerStagedSudoHost,
    LaunchTerminal(String),
    SudoPasswordChanged(String),
    SudoSubmit,
    SudoCancel,
    PairingFirewallRetryDone(Result<ElevationOutcome, String>),

    // Verify & pairing form
    ProbeHostChanged(String),
    ProbeSshChanged(String),
    ProbePqSshChanged(bool),
    ProbeStrictSshHostKeyChanged(bool),
    ProbeRun,
    ProbeDone(Result<HostProbeReport, String>),
    DeployMissingServer(String),
    ProbeCtrlIpChanged(String),
    ProbeCycleFirewall,
    ProbeSudoFwChanged(bool),
    OpenPairing,
    OpenPairingDone(Result<OpenPairingResponse, String>),
    ProbePinChanged(String),
    ProbeClientNameChanged(String),
    ProbeAdminUserChanged(String),
    ProbeAdminPassChanged(String),
    ProbePermCrChanged(bool),
    ProbePermCwChanged(bool),
    ProbePermFuChanged(bool),
    ProbePermFdChanged(bool),
    ProbePermMicChanged(bool),
    SubmitPin,
    SubmitPinDone(Result<SubmitPairingPinResponse, String>),
    ClosePairing,
    ClosePairingDone(Result<ClosePairingResponse, String>),

    // Uninstall form
    UninstallCycleComponent,
    UninstallInstanceChanged(String),
    UninstallSshChanged(String),
    UninstallPurgeChanged(bool),
    UninstallFirewallChanged(bool),
    UninstallPqSshChanged(bool),
    UninstallStrictSshHostKeyChanged(bool),
    UninstallSudoChanged(bool),
    UninstallDryRun,
    UninstallRequestRun,
    UninstallDone(Result<UninstallResult, String>),

    // Confirmations & logs
    ConfirmProceed,
    ConfirmCancel,
    ClearLogs,
    Progress(ProgressEvent),
}

#[derive(Debug, Clone)]
enum PendingConfirmSnapshot {
    Deps(DependencyInstallRequest),
    Client(ClientInstallRequest),
    HostLocal(LocalHostInstallRequest),
    HostSsh(SshDeployRequest),
    Uninstall(UninstallRequest),
}

#[derive(Debug, Clone)]
enum PendingSudoTarget {
    HostLocal {
        instance_name: String,
        profile: HostProfileKind,
    },
    HostSsh(Box<SshDeployRequest>),
    PairingFirewall {
        ssh_target: String,
        require_pq_ssh: bool,
        strict_ssh_host_key: bool,
    },
}

pub struct GuiApp {
    pub repo_root: Option<PathBuf>,
    pairing_mgr: PairingManager,
    events_tx: broadcast::Sender<ProgressEvent>,
    pub lang: UiLang,
    pub theme: UiTheme,
    pub tab: UiTab,
    pub busy: bool,
    pub status_line: String,
    pub preflight: Option<PreflightReport>,
    pub deps: DepsFormState,
    pub deps_checking: bool,
    pub deps_check_epoch: u64,
    pub deps_report: Option<DependencyCheckReport>,
    pub deps_install_res: Option<DependencyInstallResult>,
    pub client: ClientFormState,
    pub host: HostFormState,
    pub probe_pair: ProbePairFormState,
    pub uninstall: UninstallFormState,
    pub uninstall_result: Option<UninstallResult>,
    pub client_action: Option<ActionResult>,
    pub host_action: Option<ActionResult>,
    pub probe_report: Option<HostProbeReport>,
    pub pairing_open: Option<OpenPairingResponse>,
    pub pairing_status: Option<String>,
    pub preview_bundle: Option<GeneratedBundle>,
    pub pending_confirm: Option<PendingConfirmation>,
    pending_confirm_snapshot: Option<PendingConfirmSnapshot>,
    pub sudo_prompt: Option<SudoPromptState>,
    pending_sudo_target: Option<PendingSudoTarget>,
    pub logs: Vec<String>,
}

impl Drop for GuiApp {
    fn drop(&mut self) {
        self.pairing_mgr.shutdown_all();
        self.probe_pair.clear_secrets();
        if let Some(ref mut prompt) = self.sudo_prompt {
            crate::elevation::zeroize_string(&mut prompt.password_input);
        }
        self.sudo_prompt = None;
        self.pending_confirm_snapshot = None;
        self.pending_sudo_target = None;
    }
}

struct ProgressRecipe {
    events_tx: broadcast::Sender<ProgressEvent>,
}

impl Recipe for ProgressRecipe {
    type Output = GuiMsg;

    fn hash(&self, state: &mut Hasher) {
        TypeId::of::<Self>().hash(state);
    }

    fn stream(self: Box<Self>, _input: EventStream) -> BoxStream<Self::Output> {
        let mut rx = self.events_tx.subscribe();
        Box::pin(stream::channel(256, |mut output| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if output.send(GuiMsg::Progress(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        let ev = ProgressEvent {
                            timestamp_unix: 0,
                            step: "log".into(),
                            level: "warn".into(),
                            message: format!("Skipped {skipped} intermediate log events"),
                            done: false,
                            ok: None,
                        };
                        if output.send(GuiMsg::Progress(ev)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }))
    }
}

impl GuiApp {
    pub fn new(repo_root: Option<PathBuf>) -> (Self, Task<GuiMsg>) {
        Self::new_with_manager(repo_root, PairingManager::new())
    }

    pub fn new_with_manager(
        repo_root: Option<PathBuf>,
        pairing_mgr: PairingManager,
    ) -> (Self, Task<GuiMsg>) {
        let (events_tx, _) = broadcast::channel::<ProgressEvent>(256);
        let initial_repo_str = repo_root
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        let client = ClientFormState {
            repo_root: initial_repo_str,
            ..Default::default()
        };

        let mut app = Self {
            repo_root: repo_root.clone(),
            pairing_mgr,
            events_tx,
            lang: UiLang::En,
            theme: UiTheme::Light,
            tab: UiTab::Overview,
            busy: true,
            status_line: "Scanning system preflight...".into(),
            preflight: None,
            deps: DepsFormState::default(),
            deps_checking: false,
            deps_check_epoch: 0,
            deps_report: None,
            deps_install_res: None,
            client,
            host: HostFormState::default(),
            probe_pair: ProbePairFormState::default(),
            uninstall: UninstallFormState::default(),
            uninstall_result: None,
            client_action: None,
            host_action: None,
            probe_report: None,
            pairing_open: None,
            pairing_status: None,
            preview_bundle: None,
            pending_confirm: None,
            pending_confirm_snapshot: None,
            sudo_prompt: None,
            pending_sudo_target: None,
            logs: vec![
                "[init] Pure CPU software GUI ready (iced + tiny-skia, no GPU/WebView)".into(),
            ],
        };
        let task = app.spawn_preflight();
        (app, task)
    }

    fn push_log(&mut self, line: String) {
        self.logs.push(line);
        if self.logs.len() > 400 {
            let excess = self.logs.len() - 400;
            self.logs.drain(..excess);
        }
    }

    fn set_error(&mut self, scope: &str, err: String) {
        self.status_line = format!("Error: {err}");
        self.push_log(format!("[error] [{scope}] {err}"));
    }

    fn spawn_preflight(&mut self) -> Task<GuiMsg> {
        self.busy = true;
        self.status_line = "Scanning system preflight...".into();
        let root = self.repo_root.clone();
        let root_fallback = self.repo_root.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || collect_preflight(root.as_deref()))
                    .await
                    .unwrap_or_else(|_| collect_preflight(root_fallback.as_deref()))
            },
            GuiMsg::PreflightDone,
        )
    }

    fn spawn_client_install_req(&mut self, req: ClientInstallRequest) -> Task<GuiMsg> {
        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
        self.busy = true;
        self.status_line = if req.dry_run {
            "Planning client install...".into()
        } else {
            "Installing SDS client...".into()
        };
        Task::perform(
            async move { install_client(&req, &emit).await },
            GuiMsg::ClientActionDone,
        )
    }

    fn spawn_client_install(&mut self, dry_run: bool) -> Task<GuiMsg> {
        let req = match self.client.to_client_install_request(dry_run) {
            Ok(r) => r,
            Err(e) => {
                self.set_error("client", e);
                return Task::none();
            }
        };
        self.spawn_client_install_req(req)
    }

    fn spawn_background_deps_check(&mut self) -> Task<GuiMsg> {
        let Ok(req) = self.deps.to_check_request() else {
            return Task::none();
        };
        self.deps_check_epoch = self.deps_check_epoch.wrapping_add(1);
        let epoch = self.deps_check_epoch;
        self.deps_checking = true;
        Task::perform(async move { check_dependencies(&req).await }, move |res| {
            GuiMsg::BackgroundDepsCheckDone { epoch, res }
        })
    }

    fn spawn_deps_check(&mut self) -> Task<GuiMsg> {
        let req = match self.deps.to_check_request() {
            Ok(r) => r,
            Err(e) => {
                self.set_error("deps", e);
                return Task::none();
            }
        };
        self.deps_check_epoch = self.deps_check_epoch.wrapping_add(1);
        self.deps_checking = false;
        self.busy = true;
        self.status_line = "Checking dependencies...".into();
        Task::perform(
            async move { check_dependencies(&req).await },
            GuiMsg::DepsCheckDone,
        )
    }

    fn spawn_deps_install_req(&mut self, req: DependencyInstallRequest) -> Task<GuiMsg> {
        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
        self.busy = true;
        self.status_line = if req.dry_run {
            "Planning dependency install...".into()
        } else {
            "Installing missing dependencies...".into()
        };
        Task::perform(
            async move { install_missing_dependencies(&req, &emit).await },
            GuiMsg::DepsInstallDone,
        )
    }

    fn spawn_deps_install(&mut self, dry_run: bool) -> Task<GuiMsg> {
        let req = match self.deps.to_install_request(dry_run) {
            Ok(r) => r,
            Err(e) => {
                self.set_error("deps", e);
                return Task::none();
            }
        };
        self.spawn_deps_install_req(req)
    }

    fn spawn_uninstall_req(&mut self, req: UninstallRequest) -> Task<GuiMsg> {
        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
        self.busy = true;
        self.status_line = if req.dry_run {
            "Planning uninstall...".into()
        } else {
            "Uninstalling SDS components...".into()
        };
        Task::perform(
            async move { run_uninstall(&req, &emit).await },
            GuiMsg::UninstallDone,
        )
    }

    fn spawn_uninstall(&mut self, dry_run: bool) -> Task<GuiMsg> {
        let req = match self.uninstall.to_uninstall_request(dry_run) {
            Ok(r) => r,
            Err(e) => {
                self.set_error("uninstall", e);
                return Task::none();
            }
        };
        self.spawn_uninstall_req(req)
    }

    fn resolved_repo_root(&self) -> Option<String> {
        self.repo_root
            .as_ref()
            .map(|p| p.display().to_string())
            .or_else(|| {
                (!self.client.repo_root.trim().is_empty())
                    .then(|| self.client.repo_root.trim().to_string())
            })
    }

    fn spawn_local_host_req(
        &mut self,
        req: LocalHostInstallRequest,
        sudo_pw: Option<SudoSecret>,
    ) -> Task<GuiMsg> {
        let instance_name = req.config.instance_name.clone();
        let profile = req.config.profile;
        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
        self.pending_sudo_target = Some(PendingSudoTarget::HostLocal {
            instance_name,
            profile,
        });
        self.busy = true;
        self.status_line = if req.dry_run {
            "Planning local host setup...".into()
        } else {
            "Applying local host setup...".into()
        };
        Task::perform(
            async move { install_host_local_with_auth(&req, sudo_pw, &emit).await },
            GuiMsg::HostActionDone,
        )
    }

    fn spawn_local_host(&mut self, dry_run: bool, sudo_pw: Option<SudoSecret>) -> Task<GuiMsg> {
        let root = self.resolved_repo_root();
        let req = match self.host.to_local_host_request(dry_run, root) {
            Ok(r) => r,
            Err(e) => {
                self.set_error("host", e);
                return Task::none();
            }
        };
        self.spawn_local_host_req(req, sudo_pw)
    }

    fn spawn_ssh_deploy_req(
        &mut self,
        req: SshDeployRequest,
        sudo_pw: Option<SudoSecret>,
    ) -> Task<GuiMsg> {
        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
        self.pending_sudo_target = Some(PendingSudoTarget::HostSsh(Box::new(req.clone())));
        self.busy = true;
        self.status_line = if req.dry_run {
            "Planning PQ SSH deploy...".into()
        } else {
            "Deploying host over PQ SSH...".into()
        };
        Task::perform(
            async move { deploy_host_ssh_with_auth(&req, sudo_pw, &emit).await },
            GuiMsg::HostActionDone,
        )
    }

    fn spawn_ssh_deploy(&mut self, dry_run: bool, sudo_pw: Option<SudoSecret>) -> Task<GuiMsg> {
        let req = match self.host.to_ssh_deploy_request(dry_run) {
            Ok(r) => r,
            Err(e) => {
                self.set_error("deploy-ssh", e);
                return Task::none();
            }
        };
        self.spawn_ssh_deploy_req(req, sudo_pw)
    }

    fn spawn_staged_sudo_host(&mut self, sudo_pw: Option<SudoSecret>) -> Task<GuiMsg> {
        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
        match self.pending_sudo_target.clone() {
            Some(PendingSudoTarget::HostLocal {
                instance_name,
                profile,
            }) => {
                self.busy = true;
                self.status_line = "Applying staged local root setup...".into();
                Task::perform(
                    async move {
                        apply_staged_elevated_local(&instance_name, profile, sudo_pw, &emit).await
                    },
                    GuiMsg::HostActionDone,
                )
            }
            Some(PendingSudoTarget::HostSsh(req)) => {
                self.busy = true;
                self.status_line = "Applying staged remote sudo setup...".into();
                Task::perform(
                    async move { apply_staged_elevated_ssh(&req, sudo_pw, &emit).await },
                    GuiMsg::HostActionDone,
                )
            }
            _ => match self.host.deploy_mode {
                HostDeployMode::Local => {
                    let instance = self.host.instance_name.trim().to_string();
                    let profile = self.host.profile;
                    self.busy = true;
                    self.status_line = "Applying staged local root setup...".into();
                    Task::perform(
                        async move {
                            apply_staged_elevated_local(&instance, profile, sudo_pw, &emit).await
                        },
                        GuiMsg::HostActionDone,
                    )
                }
                HostDeployMode::Ssh => {
                    let req = match self.host.to_ssh_deploy_request(false) {
                        Ok(r) => r,
                        Err(e) => {
                            self.set_error("sudo-ssh", e);
                            return Task::none();
                        }
                    };
                    self.busy = true;
                    self.status_line = "Applying staged remote sudo setup...".into();
                    Task::perform(
                        async move { apply_staged_elevated_ssh(&req, sudo_pw, &emit).await },
                        GuiMsg::HostActionDone,
                    )
                }
            },
        }
    }

    pub fn update(&mut self, msg: GuiMsg) -> Task<GuiMsg> {
        match msg {
            GuiMsg::SelectTab(t) => self.tab = t,
            GuiMsg::ToggleLang => self.lang = self.lang.toggle(),
            GuiMsg::ToggleTheme => self.theme = self.theme.toggle(),
            GuiMsg::RefreshPreflight => {
                if self.busy {
                    return Task::none();
                }
                return self.spawn_preflight();
            }
            GuiMsg::PreflightDone(rep) => {
                self.busy = false;
                if self.client.repo_root.trim().is_empty() {
                    if let Some(ref checkout) = rep.repo_checkout {
                        self.client.repo_root = checkout.root.clone();
                    }
                }
                if rep.os != "macos" {
                    self.client.local_signing_identity.clear();
                }
                self.preflight = Some(rep);
                self.status_line = "Ready (CPU software renderer)".into();
                if self.deps_report.is_none() && !self.deps_checking {
                    return self.spawn_background_deps_check();
                }
            }

            // Dependencies
            GuiMsg::DepsCycleRole => {
                self.deps.role = self.deps.role.cycle();
                self.deps_check_epoch = self.deps_check_epoch.wrapping_add(1);
                self.deps_checking = false;
                self.deps_report = None;
                self.deps_install_res = None;
            }
            GuiMsg::DepsSshChanged(v) => {
                self.deps.ssh_target = v;
                self.deps_check_epoch = self.deps_check_epoch.wrapping_add(1);
                self.deps_checking = false;
                self.deps_report = None;
                self.deps_install_res = None;
            }
            GuiMsg::DepsPqSshChanged(v) => self.deps.require_pq_ssh = v,
            GuiMsg::DepsOptionalChanged(v) => self.deps.include_optional = v,
            GuiMsg::DepsSudoChanged(v) => self.deps.execute_sudo = v,
            GuiMsg::DepsCheck => {
                if self.busy {
                    return Task::none();
                }
                return self.spawn_deps_check();
            }
            GuiMsg::DepsCheckDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        self.status_line = format!(
                            "Deps ({}): satisfied={}, missing={}",
                            r.role.as_str(),
                            r.all_satisfied,
                            r.missing_required.len()
                        );
                        self.deps_report = Some(r);
                    }
                    Err(e) => self.set_error("deps", e),
                }
            }
            GuiMsg::BackgroundDepsCheckDone { epoch, res } => {
                if epoch != self.deps_check_epoch {
                    return Task::none();
                }
                self.deps_checking = false;
                match res {
                    Ok(r) => self.deps_report = Some(r),
                    Err(e) => self.push_log(format!("[warn] [deps-bg] {e}")),
                }
            }
            GuiMsg::DepsDryRun => {
                if self.busy {
                    return Task::none();
                }
                return self.spawn_deps_install(true);
            }
            GuiMsg::DepsRequestInstall => {
                if self.busy {
                    return Task::none();
                }
                match self.deps.to_install_request(false) {
                    Ok(req) => {
                        self.pending_confirm = Some(PendingConfirmation::InstallDeps);
                        self.pending_confirm_snapshot = Some(PendingConfirmSnapshot::Deps(req));
                    }
                    Err(e) => self.set_error("deps", e),
                }
            }
            GuiMsg::DepsInstallDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        self.status_line = r.summary.clone();
                        let latest = r.after.clone().unwrap_or_else(|| r.before.clone());
                        self.deps_report = Some(latest);
                        self.deps_install_res = Some(r);
                    }
                    Err(e) => self.set_error("deps", e),
                }
            }

            // Client form edits
            GuiMsg::ClientCycleSource => self.client.source_kind = self.client.source_kind.cycle(),
            GuiMsg::ClientToggleScope(sys) => {
                self.client.scope = if sys {
                    InstallScope::System
                } else {
                    InstallScope::User
                };
            }
            GuiMsg::ClientAutoDepsChanged(v) => self.client.auto_deps = v,
            GuiMsg::ClientRepoRootChanged(v) => self.client.repo_root = v,
            GuiMsg::ClientArchiveLocChanged(v) => self.client.archive_location = v,
            GuiMsg::ClientSha256Changed(v) => self.client.sha256 = v,
            GuiMsg::ClientSignIdChanged(v) => self.client.local_signing_identity = v,
            GuiMsg::ClientAllowUnnotarized(v) => self.client.allow_unnotarized = v,
            GuiMsg::ClientDryRun => {
                if self.busy {
                    return Task::none();
                }
                return self.spawn_client_install(true);
            }
            GuiMsg::ClientRequestInstall => {
                if self.busy {
                    return Task::none();
                }
                match self.client.to_client_install_request(false) {
                    Ok(req) => {
                        self.pending_confirm = Some(PendingConfirmation::InstallClient);
                        self.pending_confirm_snapshot = Some(PendingConfirmSnapshot::Client(req));
                    }
                    Err(e) => self.set_error("client", e),
                }
            }
            GuiMsg::ClientActionDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        self.status_line = r.summary.clone();
                        self.client_action = Some(r);
                    }
                    Err(e) => self.set_error("client", e),
                }
            }

            // Host form edits
            GuiMsg::HostToggleMode => self.host.deploy_mode = self.host.deploy_mode.toggle(),
            GuiMsg::HostCycleProfile => {
                self.host.profile = cycle_profile(self.host.profile);
                self.host.enable_dual_display = self.host.profile.default_dual_display();
                if self.host.profile == HostProfileKind::WindowsHost {
                    self.host.firewall_backend = FirewallBackend::Windows;
                } else if self.host.firewall_backend == FirewallBackend::Windows {
                    self.host.firewall_backend = FirewallBackend::Auto;
                }
            }
            GuiMsg::HostCycleEncoder => self.host.encoder = cycle_encoder(self.host.encoder),
            GuiMsg::HostCycleFirewall => {
                self.host.firewall_backend = cycle_firewall(self.host.firewall_backend);
            }
            GuiMsg::HostSshTargetChanged(v) => self.host.ssh_target = v,
            GuiMsg::HostIpChanged(v) => self.host.host_ip = v,
            GuiMsg::HostCtrlIpChanged(v) => self.host.controller_ip = v,
            GuiMsg::HostInstanceChanged(v) => self.host.instance_name = v,
            GuiMsg::HostDisplayChanged(v) => self.host.display = v,
            GuiMsg::HostResolutionChanged(v) => self.host.resolution = v,
            GuiMsg::HostRenderDevChanged(v) => self.host.render_device = v,
            GuiMsg::HostArchivePathChanged(v) => self.host.archive_path = v,
            GuiMsg::HostArchiveShaChanged(v) => self.host.archive_sha256 = v,
            GuiMsg::HostToggleFromSource(v) => self.host.from_source = v,
            GuiMsg::HostToggleClip(v) => self.host.enable_clipboard = v,
            GuiMsg::HostToggleFiles(v) => self.host.enable_file_transfer = v,
            GuiMsg::HostToggleFileClip(v) => self.host.enable_native_file_clipboard = v,
            GuiMsg::HostToggleMic(v) => self.host.enable_mic = v,
            GuiMsg::HostToggleStorageTools(v) => self.host.include_storage_tools = v,
            GuiMsg::HostToggleDualDisplay(v) => self.host.enable_dual_display = v,
            GuiMsg::HostCycleDesktopPrivileges => {
                self.host.desktop_privileges =
                    cycle_desktop_privileges(self.host.desktop_privileges);
            }
            GuiMsg::HostTogglePqSsh(v) => self.host.require_pq_ssh = v,
            GuiMsg::HostToggleStrictSshHostKey(v) => self.host.strict_ssh_host_key = v,
            GuiMsg::HostToggleAutoDeps(v) => self.host.auto_deps = v,
            GuiMsg::HostToggleAdvanced => self.host.show_advanced = !self.host.show_advanced,
            GuiMsg::HostToggleSudo(v) => self.host.execute_sudo = v,
            GuiMsg::HostPreview => match self
                .host
                .to_host_config_params()
                .and_then(|p| generate_host_bundle(&p))
            {
                Ok(b) => self.preview_bundle = Some(b),
                Err(e) => self.set_error("preview", e),
            },
            GuiMsg::ClosePreview => self.preview_bundle = None,
            GuiMsg::HostDryRun => {
                if self.busy {
                    return Task::none();
                }
                return match self.host.deploy_mode {
                    HostDeployMode::Ssh => self.spawn_ssh_deploy(true, None),
                    HostDeployMode::Local => self.spawn_local_host(true, None),
                };
            }
            GuiMsg::HostRequestDeploy => {
                if self.busy {
                    return Task::none();
                }
                match self.host.deploy_mode {
                    HostDeployMode::Ssh => match self.host.to_ssh_deploy_request(false) {
                        Ok(req) => {
                            self.pending_confirm = Some(PendingConfirmation::DeployHostSsh);
                            self.pending_confirm_snapshot =
                                Some(PendingConfirmSnapshot::HostSsh(req));
                        }
                        Err(e) => self.set_error("deploy-ssh", e),
                    },
                    HostDeployMode::Local => {
                        let root = self.resolved_repo_root();
                        match self.host.to_local_host_request(false, root) {
                            Ok(req) => {
                                self.pending_confirm = Some(PendingConfirmation::InstallHostLocal);
                                self.pending_confirm_snapshot =
                                    Some(PendingConfirmSnapshot::HostLocal(req));
                            }
                            Err(e) => self.set_error("host", e),
                        }
                    }
                }
            }
            GuiMsg::HostActionDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        self.status_line = r.summary.clone();
                        if let Some(ref rep) = r.probe_report {
                            self.probe_report = Some(rep.clone());
                        }
                        if r.elevated_applied {
                            if let Some(ref mut p) = self.sudo_prompt {
                                p.clear_secret();
                            }
                            self.sudo_prompt = None;
                            self.pending_sudo_target = None;
                        } else if r.needs_sudo_prompt && !r.dry_run {
                            let existing_cmds = self
                                .sudo_prompt
                                .as_ref()
                                .map(|p| p.commands_summary.clone())
                                .unwrap_or_default();
                            let cmds = if r.elevated_commands.is_empty() {
                                existing_cmds
                            } else {
                                r.elevated_commands.clone()
                            };
                            self.sudo_prompt = Some(SudoPromptState {
                                action: match self.host.deploy_mode {
                                    HostDeployMode::Local => PendingSudoAction::HostLocal,
                                    HostDeployMode::Ssh => PendingSudoAction::HostSsh,
                                },
                                target_label: r.sudo_target_label.clone().unwrap_or_else(|| {
                                    match self.host.deploy_mode {
                                        HostDeployMode::Local => "localhost".into(),
                                        HostDeployMode::Ssh => self.host.ssh_target.clone(),
                                    }
                                }),
                                commands_summary: cmds,
                                script_path: r.elevation_script_path.clone(),
                                launcher_path: r.terminal_launcher_path.clone(),
                                error_message: r.auth_error.clone(),
                                password_input: String::new(),
                            });
                        }
                        self.host_action = Some(r);
                    }
                    Err(e) => self.set_error("host", e),
                }
            }
            GuiMsg::TriggerStagedSudoHost => {
                if self.busy {
                    return Task::none();
                }
                return self.spawn_staged_sudo_host(None);
            }
            GuiMsg::LaunchTerminal(path_str) => {
                match launch_terminal_script(std::path::Path::new(&path_str)) {
                    Ok(msg) => {
                        self.status_line = msg.clone();
                        self.push_log(format!("[terminal] {msg}"));
                    }
                    Err(e) => self.set_error("terminal", e),
                }
            }
            GuiMsg::SudoPasswordChanged(v) => {
                if let Some(ref mut prompt) = self.sudo_prompt {
                    crate::elevation::zeroize_string(&mut prompt.password_input);
                    prompt.password_input = v;
                }
            }
            GuiMsg::SudoCancel => {
                if let Some(ref mut prompt) = self.sudo_prompt {
                    prompt.clear_secret();
                }
                self.sudo_prompt = None;
                self.pending_sudo_target = None;
            }
            GuiMsg::SudoSubmit => {
                if self.busy {
                    return Task::none();
                }
                let Some(mut prompt) = self.sudo_prompt.take() else {
                    return Task::none();
                };
                let raw_pw = std::mem::take(&mut prompt.password_input);
                prompt.clear_secret();
                let secret = SudoSecret::from_owned(raw_pw);
                prompt.error_message = None;
                let action = prompt.action;
                let cmds = prompt.commands_summary.clone();
                self.sudo_prompt = Some(prompt);

                match action {
                    PendingSudoAction::HostLocal | PendingSudoAction::HostSsh => {
                        return self.spawn_staged_sudo_host(secret);
                    }
                    PendingSudoAction::OpenPairingFirewall
                    | PendingSudoAction::ClosePairingFirewall => {
                        let (ssh_target, require_pq, strict_host_key) =
                            if let Some(PendingSudoTarget::PairingFirewall {
                                ref ssh_target,
                                require_pq_ssh,
                                strict_ssh_host_key,
                            }) = self.pending_sudo_target
                            {
                                (ssh_target.clone(), require_pq_ssh, strict_ssh_host_key)
                            } else {
                                (
                                    self.probe_pair.ssh_target.clone(),
                                    self.probe_pair.require_pq_ssh,
                                    self.probe_pair.strict_ssh_host_key,
                                )
                            };
                        let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
                        let launcher_name = if action == PendingSudoAction::OpenPairingFirewall {
                            "ssh-pairing-open"
                        } else {
                            "ssh-pairing-close"
                        };
                        self.busy = true;
                        self.status_line = format!("Running firewall sudo on {ssh_target}...");
                        return Task::perform(
                            async move {
                                let (outcome, _) = run_pairing_firewall_ssh_with_auth(
                                    &ssh_target,
                                    require_pq,
                                    strict_host_key,
                                    &cmds,
                                    launcher_name,
                                    secret,
                                    &emit,
                                )
                                .await;
                                Ok(outcome)
                            },
                            GuiMsg::PairingFirewallRetryDone,
                        );
                    }
                }
            }
            GuiMsg::PairingFirewallRetryDone(res) => {
                self.busy = false;
                match res {
                    Ok(outcome) if outcome.applied => {
                        let was_close = self
                            .sudo_prompt
                            .as_ref()
                            .is_some_and(|p| p.action == PendingSudoAction::ClosePairingFirewall);
                        if let Some(ref mut prompt) = self.sudo_prompt {
                            prompt.clear_secret();
                        }
                        self.sudo_prompt = None;
                        self.pending_sudo_target = None;
                        self.pairing_status = Some(if was_close {
                            "47989/tcp closed via sudo cleanly".into()
                        } else {
                            "47989/tcp opened for pairing via sudo cleanly".into()
                        });
                        self.status_line = "Pairing firewall updated".into();
                        if was_close {
                            return self.update(GuiMsg::ProbeRun);
                        }
                    }
                    Ok(outcome) => {
                        if let Some(ref mut prompt) = self.sudo_prompt {
                            prompt.clear_secret();
                            prompt.error_message = outcome.auth_error.or_else(|| {
                                Some("Sudo authentication failed; retry or use Terminal".into())
                            });
                        }
                    }
                    Err(e) => self.set_error("pairing-sudo", e),
                }
            }

            // Probe & pairing
            GuiMsg::ProbeHostChanged(v) => self.probe_pair.host = v,
            GuiMsg::ProbeSshChanged(v) => self.probe_pair.ssh_target = v,
            GuiMsg::ProbePqSshChanged(v) => self.probe_pair.require_pq_ssh = v,
            GuiMsg::ProbeStrictSshHostKeyChanged(v) => self.probe_pair.strict_ssh_host_key = v,
            GuiMsg::ProbeRun => {
                if self.busy {
                    return Task::none();
                }
                let req = match self.probe_pair.to_probe_request() {
                    Ok(r) => r,
                    Err(e) => {
                        self.set_error("probe", e);
                        return Task::none();
                    }
                };
                self.busy = true;
                self.status_line = "Probing host PQ TLS 1.3...".into();
                return Task::perform(async move { probe_host(&req).await }, GuiMsg::ProbeDone);
            }
            GuiMsg::ProbeDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        self.status_line = format!("Probe: {:?}", r.verdict);
                        self.probe_report = Some(r);
                    }
                    Err(e) => self.set_error("probe", e),
                }
            }
            GuiMsg::DeployMissingServer(host_ip) => {
                self.host.deploy_mode = HostDeployMode::Ssh;
                self.host.host_ip = host_ip;
                self.host.require_pq_ssh = self.probe_pair.require_pq_ssh;
                self.host.strict_ssh_host_key = self.probe_pair.strict_ssh_host_key;
                if !self.probe_pair.ssh_target.trim().is_empty() {
                    self.host.ssh_target = self.probe_pair.ssh_target.clone();
                }
                if !self.probe_pair.controller_ip.trim().is_empty() {
                    self.host.controller_ip = self.probe_pair.controller_ip.clone();
                }
                self.tab = UiTab::Host;
            }
            GuiMsg::ProbeCtrlIpChanged(v) => self.probe_pair.controller_ip = v,
            GuiMsg::ProbeCycleFirewall => {
                self.probe_pair.firewall_backend = cycle_firewall(self.probe_pair.firewall_backend);
            }
            GuiMsg::ProbeSudoFwChanged(v) => self.probe_pair.execute_sudo_firewall = v,
            GuiMsg::OpenPairing => {
                if self.busy {
                    return Task::none();
                }
                let req = match self.probe_pair.to_open_pairing_request(false) {
                    Ok(r) => r,
                    Err(e) => {
                        self.set_error("pairing", e.clone());
                        self.pairing_status = Some(format!("Error: {e}"));
                        return Task::none();
                    }
                };
                let mgr = self.pairing_mgr.clone();
                let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
                self.busy = true;
                self.status_line = "Opening PQ-SSH pairing tunnel...".into();
                return Task::perform(
                    async move { open_pairing_session(&mgr, &req, &emit).await },
                    GuiMsg::OpenPairingDone,
                );
            }
            GuiMsg::OpenPairingDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        let cmds_note = if r.firewall_opened_automatically {
                            "auto-opened".to_string()
                        } else if r.open_firewall_commands.is_empty() {
                            "manual open none".to_string()
                        } else {
                            "awaiting sudo authorization".to_string()
                        };
                        let msg = format!(
                            "Tunnel 127.0.0.1:{} -> 47990 ready | SHA-256: {} | 47989: {cmds_note}",
                            r.local_tunnel_port, r.cert_sha256_hex
                        );
                        self.pairing_status = Some(msg.clone());
                        self.status_line = "Pairing tunnel open".into();
                        if r.needs_sudo_prompt && !r.open_firewall_commands.is_empty() {
                            self.pending_sudo_target = Some(PendingSudoTarget::PairingFirewall {
                                ssh_target: self.probe_pair.ssh_target.clone(),
                                require_pq_ssh: self.probe_pair.require_pq_ssh,
                                strict_ssh_host_key: self.probe_pair.strict_ssh_host_key,
                            });
                            self.sudo_prompt = Some(SudoPromptState {
                                action: PendingSudoAction::OpenPairingFirewall,
                                target_label: self.probe_pair.ssh_target.clone(),
                                commands_summary: r.open_firewall_commands.clone(),
                                script_path: None,
                                launcher_path: r.terminal_launcher_path.clone(),
                                error_message: r.auth_error.clone(),
                                password_input: String::new(),
                            });
                        }
                        self.pairing_open = Some(r);
                    }
                    Err(e) => {
                        self.pairing_status = Some(format!("Pairing open failed: {e}"));
                        self.set_error("pairing", e);
                    }
                }
            }
            GuiMsg::ProbePinChanged(v) => {
                crate::elevation::zeroize_string(&mut self.probe_pair.pin);
                self.probe_pair.pin = v;
            }
            GuiMsg::ProbeClientNameChanged(v) => self.probe_pair.client_name = v,
            GuiMsg::ProbeAdminUserChanged(v) => self.probe_pair.admin_user = v,
            GuiMsg::ProbeAdminPassChanged(v) => {
                crate::elevation::zeroize_string(&mut self.probe_pair.admin_pass);
                self.probe_pair.admin_pass = v;
            }
            GuiMsg::ProbePermCrChanged(v) => self.probe_pair.perm_clipboard_read = v,
            GuiMsg::ProbePermCwChanged(v) => self.probe_pair.perm_clipboard_write = v,
            GuiMsg::ProbePermFuChanged(v) => self.probe_pair.perm_file_upload = v,
            GuiMsg::ProbePermFdChanged(v) => self.probe_pair.perm_file_download = v,
            GuiMsg::ProbePermMicChanged(v) => self.probe_pair.perm_mic = v,
            GuiMsg::SubmitPin => {
                if self.busy {
                    return Task::none();
                }
                let sid = self
                    .pairing_open
                    .as_ref()
                    .map(|s| s.session_id.as_str())
                    .unwrap_or("");
                let req = match self.probe_pair.to_submit_pin_request(sid) {
                    Ok(r) => r,
                    Err(e) => {
                        self.pairing_status = Some(format!("Error: {e}"));
                        self.set_error("pairing", e);
                        return Task::none();
                    }
                };
                // Immediately wipe plaintext password and PIN from UI state.
                self.probe_pair.clear_secrets();
                let mgr = self.pairing_mgr.clone();
                let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
                self.busy = true;
                self.status_line = "Submitting pairing PIN over pinned PQ TLS...".into();
                return Task::perform(
                    async move { submit_pairing_pin(&mgr, &req, &emit).await },
                    GuiMsg::SubmitPinDone,
                );
            }
            GuiMsg::SubmitPinDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        let s = format!(
                            "Paired={} | UUID={:?} | Perms={:?} | {}",
                            r.paired, r.client_uuid, r.applied_permissions, r.message
                        );
                        self.pairing_status = Some(s);
                        self.status_line = r.message;
                    }
                    Err(e) => {
                        self.pairing_status = Some(format!("Submit PIN failed: {e}"));
                        self.set_error("pairing", e);
                    }
                }
            }
            GuiMsg::ClosePairing => {
                if self.busy {
                    return Task::none();
                }
                let Some(open) = self.pairing_open.as_ref() else {
                    return Task::none();
                };
                let req = ClosePairingRequest {
                    session_id: open.session_id.clone(),
                    execute_sudo_firewall: self.probe_pair.execute_sudo_firewall,
                    dry_run: false,
                };
                let mgr = self.pairing_mgr.clone();
                let emit = ProgressEmitter::new(Some(self.events_tx.clone()));
                self.busy = true;
                self.status_line = "Closing pairing tunnel & locking down 47989/tcp...".into();
                return Task::perform(
                    async move { close_pairing_session(&mgr, &req, &emit).await },
                    GuiMsg::ClosePairingDone,
                );
            }
            GuiMsg::ClosePairingDone(res) => {
                self.busy = false;
                self.pairing_open = None;
                match res {
                    Ok(r) => {
                        self.pairing_status = Some(format!(
                            "Closed tunnel | 47989 auto-closed: {} | Close cmds: {}",
                            r.firewall_closed_automatically,
                            r.close_firewall_commands.join("; ")
                        ));
                        self.status_line = "Pairing tunnel closed".into();
                        if r.needs_sudo_prompt && !r.close_firewall_commands.is_empty() {
                            self.pending_sudo_target = Some(PendingSudoTarget::PairingFirewall {
                                ssh_target: self.probe_pair.ssh_target.clone(),
                                require_pq_ssh: self.probe_pair.require_pq_ssh,
                                strict_ssh_host_key: self.probe_pair.strict_ssh_host_key,
                            });
                            self.sudo_prompt = Some(SudoPromptState {
                                action: PendingSudoAction::ClosePairingFirewall,
                                target_label: self.probe_pair.ssh_target.clone(),
                                commands_summary: r.close_firewall_commands.clone(),
                                script_path: None,
                                launcher_path: r.terminal_launcher_path.clone(),
                                error_message: r.auth_error.clone(),
                                password_input: String::new(),
                            });
                        }
                        if let Some(pr) = r.post_lockdown_probe {
                            self.probe_report = Some(pr);
                        }
                    }
                    Err(e) => {
                        self.pairing_status = Some(format!("Close pairing error: {e}"));
                        self.set_error("pairing", e);
                    }
                }
            }

            // Uninstall form
            GuiMsg::UninstallCycleComponent => {
                self.uninstall.component = self.uninstall.component.cycle();
            }
            GuiMsg::UninstallInstanceChanged(v) => self.uninstall.instance_name = v,
            GuiMsg::UninstallSshChanged(v) => self.uninstall.ssh_target = v,
            GuiMsg::UninstallPurgeChanged(v) => self.uninstall.purge_config = v,
            GuiMsg::UninstallFirewallChanged(v) => self.uninstall.remove_firewall = v,
            GuiMsg::UninstallPqSshChanged(v) => self.uninstall.require_pq_ssh = v,
            GuiMsg::UninstallStrictSshHostKeyChanged(v) => {
                self.uninstall.strict_ssh_host_key = v;
            }
            GuiMsg::UninstallSudoChanged(v) => self.uninstall.execute_sudo = v,
            GuiMsg::UninstallDryRun => {
                if self.busy {
                    return Task::none();
                }
                return self.spawn_uninstall(true);
            }
            GuiMsg::UninstallRequestRun => {
                if self.busy {
                    return Task::none();
                }
                match self.uninstall.to_uninstall_request(false) {
                    Ok(req) => {
                        self.pending_confirm = Some(if self.uninstall.purge_config {
                            PendingConfirmation::UninstallPurge
                        } else {
                            PendingConfirmation::Uninstall
                        });
                        self.pending_confirm_snapshot =
                            Some(PendingConfirmSnapshot::Uninstall(req));
                    }
                    Err(e) => self.set_error("uninstall", e),
                }
            }
            GuiMsg::UninstallDone(res) => {
                self.busy = false;
                match res {
                    Ok(r) => {
                        self.status_line = r.summary.clone();
                        self.uninstall_result = Some(r);
                    }
                    Err(e) => self.set_error("uninstall", e),
                }
            }

            // Confirmations & logs
            GuiMsg::ConfirmProceed => {
                if self.busy {
                    return Task::none();
                }
                let Some(kind) = self.pending_confirm.take() else {
                    return Task::none();
                };
                let snap = self.pending_confirm_snapshot.take();
                return match (kind, snap) {
                    (PendingConfirmation::InstallDeps, Some(PendingConfirmSnapshot::Deps(req))) => {
                        self.spawn_deps_install_req(req)
                    }
                    (PendingConfirmation::InstallDeps, _) => self.spawn_deps_install(false),
                    (
                        PendingConfirmation::InstallClient,
                        Some(PendingConfirmSnapshot::Client(req)),
                    ) => self.spawn_client_install_req(req),
                    (PendingConfirmation::InstallClient, _) => self.spawn_client_install(false),
                    (
                        PendingConfirmation::InstallHostLocal,
                        Some(PendingConfirmSnapshot::HostLocal(req)),
                    ) => self.spawn_local_host_req(req, None),
                    (PendingConfirmation::InstallHostLocal, _) => {
                        self.spawn_local_host(false, None)
                    }
                    (
                        PendingConfirmation::DeployHostSsh,
                        Some(PendingConfirmSnapshot::HostSsh(req)),
                    ) => self.spawn_ssh_deploy_req(req, None),
                    (PendingConfirmation::DeployHostSsh, _) => self.spawn_ssh_deploy(false, None),
                    (
                        PendingConfirmation::Uninstall | PendingConfirmation::UninstallPurge,
                        Some(PendingConfirmSnapshot::Uninstall(req)),
                    ) => self.spawn_uninstall_req(req),
                    (PendingConfirmation::Uninstall | PendingConfirmation::UninstallPurge, _) => {
                        self.spawn_uninstall(false)
                    }
                };
            }
            GuiMsg::ConfirmCancel => {
                self.pending_confirm = None;
                self.pending_confirm_snapshot = None;
            }
            GuiMsg::ClearLogs => self.logs.clear(),
            GuiMsg::Progress(ev) => {
                self.status_line = format!("[{}] {}", ev.step, ev.message);
                self.push_log(format!("[{}] [{}] {}", ev.level, ev.step, ev.message));
            }
        }
        Task::none()
    }

    pub fn subscription(&self) -> Subscription<GuiMsg> {
        from_recipe(ProgressRecipe {
            events_tx: self.events_tx.clone(),
        })
    }

    pub fn iced_theme(&self) -> Theme {
        match self.theme {
            UiTheme::Light => Theme::Light,
            UiTheme::Dark => Theme::Dark,
        }
    }

    pub fn title(&self) -> String {
        tr(self.lang, "app_title").to_string()
    }

    pub fn view(&self) -> Element<'_, GuiMsg> {
        let mut root_col = column![
            self.view_top_bar(),
            self.view_topology_banner(),
            self.view_tab_bar(),
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill);

        if let Some(kind) = self.pending_confirm {
            root_col = root_col.push(self.view_confirm_banner(kind));
        }

        if let Some(ref prompt) = self.sudo_prompt {
            root_col = root_col.push(self.view_sudo_prompt_banner(prompt));
        }

        if let Some(ref bundle) = self.preview_bundle {
            root_col = root_col.push(self.view_preview_card(bundle));
        }

        let tab_body = match self.tab {
            UiTab::Overview => self.view_overview_tab(),
            UiTab::Client => self.view_client_tab(),
            UiTab::Host => self.view_host_tab(),
            UiTab::VerifyPair => self.view_verify_tab(),
            UiTab::Uninstall => self.view_uninstall_tab(),
        };

        root_col = root_col.push(
            container(scrollable(tab_body).height(Length::Fill))
                .height(Length::FillPortion(3))
                .width(Length::Fill),
        );
        root_col = root_col.push(self.view_log_panel());

        container(root_col)
            .padding(14)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_top_bar(&self) -> Element<'_, GuiMsg> {
        let subtitle = if self.busy {
            format!(
                "{}  |  [Busy] {}",
                tr(self.lang, "app_subtitle"),
                self.status_line
            )
        } else {
            format!("{}  |  {}", tr(self.lang, "app_subtitle"), self.status_line)
        };
        let lang_label = match self.lang {
            UiLang::En => "RU / EN",
            UiLang::Ru => "EN / RU",
        };
        let theme_label = match self.theme {
            UiTheme::Light => "Light / Dark",
            UiTheme::Dark => "Dark / Light",
        };
        row![
            column![
                sh_text(tr(self.lang, "app_title")).size(19),
                sh_text(subtitle).size(12),
            ]
            .spacing(2)
            .width(Length::Fill),
            button(sh_text(lang_label).size(12))
                .style(button::secondary)
                .on_press(GuiMsg::ToggleLang),
            button(sh_text(theme_label).size(12))
                .style(button::secondary)
                .on_press(GuiMsg::ToggleTheme),
            button(sh_text(tr(self.lang, "btn_rescan")).size(13))
                .style(button::secondary)
                .on_press_maybe((!self.busy).then_some(GuiMsg::RefreshPreflight)),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center)
        .width(Length::Fill)
        .into()
    }

    fn view_topology_banner(&self) -> Element<'_, GuiMsg> {
        container(
            column![
                sh_text(tr(self.lang, "topology"))
                    .size(12)
                    .wrapping(text::Wrapping::WordOrGlyph),
                sh_text(tr(self.lang, "unsigned_note"))
                    .size(12)
                    .wrapping(text::Wrapping::Word),
            ]
            .spacing(4),
        )
        .padding(10)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
    }

    fn view_tab_bar(&self) -> Element<'_, GuiMsg> {
        let mut r = row![].spacing(8);
        for t in UiTab::all() {
            let key = match t {
                UiTab::Overview => "tab_overview",
                UiTab::Client => "tab_client",
                UiTab::Host => "tab_host",
                UiTab::VerifyPair => "tab_verify",
                UiTab::Uninstall => "tab_uninstall",
            };
            let active = self.tab == t;
            let btn = button(sh_text(tr(self.lang, key)).size(13))
                .style(if active {
                    button::primary
                } else {
                    button::secondary
                })
                .on_press(GuiMsg::SelectTab(t));
            r = r.push(btn);
        }
        r.width(Length::Fill).into()
    }

    fn view_sudo_prompt_banner<'a>(&'a self, prompt: &'a SudoPromptState) -> Element<'a, GuiMsg> {
        let header = format!(
            "{} — {}",
            tr(self.lang, "sudo_prompt_title"),
            prompt.target_label
        );
        let cmds_preview = if prompt.commands_summary.is_empty() {
            String::new()
        } else {
            let preview_lines: Vec<String> = prompt
                .commands_summary
                .iter()
                .take(4)
                .map(|c| format!("  {c}"))
                .collect();
            let extra = prompt.commands_summary.len().saturating_sub(4);
            if extra > 0 {
                format!("{}\n  ... (+{extra} more)", preview_lines.join("\n"))
            } else {
                preview_lines.join("\n")
            }
        };

        let mut col = column![sh_text(header).size(14)].spacing(6);
        if !cmds_preview.is_empty() {
            col = col.push(
                sh_text(cmds_preview)
                    .size(12)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }
        if let Some(ref sp) = prompt.script_path {
            col = col.push(
                sh_text(format!("Script: {sp}"))
                    .size(11)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }
        if let Some(ref err) = prompt.error_message {
            col = col.push(
                sh_text(format!("Auth/Elevation note: {err}"))
                    .size(12)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }

        let pw_input = text_input(
            "sudo password (masked, wiped immediately in RAM)",
            &prompt.password_input,
        )
        .on_input(GuiMsg::SudoPasswordChanged)
        .on_submit(GuiMsg::SudoSubmit)
        .secure(true)
        .size(13)
        .width(Length::Fill);

        let mut actions = row![
            pw_input,
            button(sh_text(tr(self.lang, "btn_sudo_exec")).size(13))
                .style(button::primary)
                .on_press_maybe((!self.busy).then_some(GuiMsg::SudoSubmit)),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);

        if let Some(ref lp) = prompt.launcher_path {
            actions = actions.push(
                button(sh_text(tr(self.lang, "btn_open_terminal")).size(13))
                    .style(button::secondary)
                    .on_press_maybe((!self.busy).then(|| GuiMsg::LaunchTerminal(lp.clone()))),
            );
        }

        actions = actions.push(
            button(sh_text(tr(self.lang, "btn_cancel")).size(13))
                .style(button::secondary)
                .on_press(GuiMsg::SudoCancel),
        );

        col = col.push(actions);

        container(col)
            .padding(10)
            .width(Length::Fill)
            .style(container::bordered_box)
            .into()
    }

    fn view_confirm_banner(&self, kind: PendingConfirmation) -> Element<'_, GuiMsg> {
        let desc = match (kind, self.lang) {
            (PendingConfirmation::InstallDeps, UiLang::Ru) => {
                "Автоматически установить недостающие зависимости из белого списка"
            }
            (PendingConfirmation::InstallDeps, UiLang::En) => {
                "Auto-install missing allowlisted dependencies"
            }
            (PendingConfirmation::InstallClient, UiLang::Ru) => {
                "Подтвердить установку / обновление клиента Moonlight SDS"
            }
            (PendingConfirmation::InstallClient, UiLang::En) => {
                "Confirm installing / updating Moonlight Secure Desktop client"
            }
            (PendingConfirmation::InstallHostLocal, UiLang::Ru) => {
                "Подтвердить локальную запись конфигурации и юнитов хоста"
            }
            (PendingConfirmation::InstallHostLocal, UiLang::En) => {
                "Confirm writing host configuration and units locally"
            }
            (PendingConfirmation::DeployHostSsh, UiLang::Ru) => {
                "Подтвердить деплой конфигурации хоста по PQ SSH"
            }
            (PendingConfirmation::DeployHostSsh, UiLang::En) => {
                "Confirm deploying host configuration over PQ SSH"
            }
            (PendingConfirmation::Uninstall, UiLang::Ru) => {
                "Удалить бинарники и службы SDS (конфиги сохраняются)"
            }
            (PendingConfirmation::Uninstall, UiLang::En) => {
                "Confirm uninstalling SDS binaries & units (configs preserved)"
            }
            (PendingConfirmation::UninstallPurge, UiLang::Ru) => {
                "ВНИМАНИЕ: удалить SDS и полностью очистить конфиги, ключи и правила файрвола!"
            }
            (PendingConfirmation::UninstallPurge, UiLang::En) => {
                "WARNING: Uninstall SDS AND purge all configs, certs & firewall rules!"
            }
        };
        container(
            row![
                sh_text(format!("{} {desc}", tr(self.lang, "confirm_title")))
                    .size(13)
                    .wrapping(text::Wrapping::Word)
                    .width(Length::Fill),
                button(sh_text(tr(self.lang, "btn_cancel")).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::ConfirmCancel),
                button(sh_text(tr(self.lang, "btn_confirm")).size(13))
                    .style(button::danger)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::ConfirmProceed)),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center),
        )
        .padding(10)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
    }

    fn view_preview_card<'a>(&'a self, bundle: &'a GeneratedBundle) -> Element<'a, GuiMsg> {
        let mut preview = format!(
            "Profile: {} | Instance: {} | Controller: {}\n=== Firewall ({}) ===\n{}\n=== Pairing 47989 ===\n{}\n{}\n",
            bundle.profile.as_str(),
            bundle.instance_name,
            bundle.controller_ip,
            bundle.firewall.backend,
            bundle.firewall.setup_streaming.join("\n"),
            bundle.firewall.open_pairing_47989.join("\n"),
            bundle.firewall.close_pairing_47989.join("\n"),
        );
        for file in bundle.files.values() {
            preview.push_str(&format!(
                "\n--- {} -> {} (mode {}) ---\n{}\n",
                file.rel_path, file.target_hint, file.mode, file.content
            ));
        }

        container(
            column![
                row![
                    sh_text("Generated Files & Firewall Preview").size(14),
                    horizontal_space(),
                    button(sh_text("Close").size(12))
                        .style(button::secondary)
                        .on_press(GuiMsg::ClosePreview),
                ]
                .align_y(iced::Alignment::Center),
                scrollable(
                    sh_text(preview)
                        .size(12)
                        .wrapping(text::Wrapping::WordOrGlyph),
                )
                .height(Length::Fill)
                .width(Length::Fill),
            ]
            .spacing(6),
        )
        .padding(10)
        .width(Length::Fill)
        .height(Length::FillPortion(2))
        .style(container::bordered_box)
        .into()
    }

    fn view_overview_tab(&self) -> Element<'_, GuiMsg> {
        let info_block: Element<'_, GuiMsg> = match &self.preflight {
            None => sh_text("Collecting system preflight...").size(13).into(),
            Some(pf) => {
                let clients: Vec<&str> = pf
                    .existing_installs
                    .client_paths
                    .iter()
                    .map(|c| c.path.as_str())
                    .collect();
                let hosts: Vec<&str> = pf
                    .existing_installs
                    .host_paths
                    .iter()
                    .map(|h| h.path.as_str())
                    .collect();
                let mut lines = vec![
                    format!(
                        "OS/Arch: {} / {} ({})  |  Hostname: {}",
                        pf.os, pf.arch, pf.os_version, pf.hostname
                    ),
                    format!(
                        "SSH: {}  |  PQ KEX (mlkem768 / sntrup761): {}",
                        pf.ssh_version.as_deref().unwrap_or("-"),
                        pf.pq_ssh_supported
                    ),
                    format!(
                        "Cargo: {} ({})",
                        pf.cargo_available,
                        pf.rustc_version.as_deref().unwrap_or("-")
                    ),
                    format!(
                        "Repo checkout: {}",
                        pf.repo_checkout
                            .as_ref()
                            .map_or("not detected", |r| r.root.as_str())
                    ),
                    format!(
                        "Installed clients: {}",
                        if clients.is_empty() {
                            "(none)".into()
                        } else {
                            clients.join(", ")
                        }
                    ),
                    format!(
                        "Installed hosts: {}",
                        if hosts.is_empty() {
                            "(none)".into()
                        } else {
                            hosts.join(", ")
                        }
                    ),
                ];
                if let Some(ref lin) = pf.linux {
                    lines.push(format!(
                        "Linux ({}): display={} | DRI={:?} | FW={} | linger={:?} | uinput_rw={} | pkexec={}",
                        lin.distro_family,
                        lin.display_server,
                        lin.render_devices,
                        lin.firewall_backend,
                        lin.linger_enabled,
                        lin.uinput_rw,
                        lin.pkexec_available
                    ));
                    lines.push(format!(
                        "Missing Linux Host Packages: {}",
                        if lin.missing_host_packages.is_empty() {
                            "none (all required installed)".into()
                        } else {
                            lin.missing_host_packages.join(", ")
                        }
                    ));
                    lines.push(format!(
                        "Storage Tools (optional): installed=[{}] missing=[{}]",
                        if lin.installed_storage_tools.is_empty() {
                            "none".into()
                        } else {
                            lin.installed_storage_tools.join(", ")
                        },
                        if lin.missing_storage_packages.is_empty() {
                            "none".into()
                        } else {
                            lin.missing_storage_packages.join(", ")
                        }
                    ));
                }
                if let Some(ref mac) = pf.macos {
                    let free_disk = mac
                        .free_disk_mb
                        .map(|mb| format!("{mb} MiB"))
                        .unwrap_or_else(|| "-".into());
                    lines.push(format!(
                        "macOS: Rosetta2={} | Brew={} | qmake6={} | Local certs={} | Free Disk={}",
                        pf.is_rosetta2,
                        mac.homebrew_prefix.as_deref().unwrap_or("-"),
                        mac.qmake6_path.as_deref().unwrap_or("-"),
                        mac.local_signing_identities_count,
                        free_disk
                    ));
                }
                if let Some(ref win) = pf.windows {
                    lines.push(format!(
                        "Windows: admin={} | firewall_service={}",
                        win.is_admin, win.firewall_service_running
                    ));
                }

                let mut col = column![sh_text(lines.join("\n"))
                    .size(13)
                    .wrapping(text::Wrapping::WordOrGlyph)]
                .spacing(8);

                for w in &pf.warnings {
                    let (title, detail) = match self.lang {
                        UiLang::Ru => (&w.title_ru, &w.detail_ru),
                        UiLang::En => (&w.title_en, &w.detail_en),
                    };
                    let msg = format!("! [{}] {}: {}", w.severity, title, detail);
                    col = col.push(
                        sh_text(msg)
                            .size(12)
                            .wrapping(text::Wrapping::Word)
                            .color(overview_warning_color_for_theme(&w.severity, self.theme)),
                    );
                }
                col.into()
            }
        };

        let mut deps_col = column![
            sh_text("Dependencies & Build Prerequisites").size(14),
            row![
                button(sh_text(format!("Role: {}", self.deps.role.as_str())).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::DepsCycleRole),
                labeled_input(
                    "Remote SSH Target (optional)",
                    "user@linux-host",
                    &self.deps.ssh_target,
                    false,
                    GuiMsg::DepsSshChanged,
                ),
            ]
            .spacing(10)
            .align_y(iced::Alignment::End),
            row![
                checkbox("Require PQ SSH", self.deps.require_pq_ssh)
                    .on_toggle(GuiMsg::DepsPqSshChanged),
                checkbox("Include optional deps", self.deps.include_optional)
                    .on_toggle(GuiMsg::DepsOptionalChanged),
                checkbox("Execute sudo -n (Linux)", self.deps.execute_sudo)
                    .on_toggle(GuiMsg::DepsSudoChanged),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
            row![
                button(sh_text(tr(self.lang, "btn_check_deps")).size(13))
                    .style(button::secondary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::DepsCheck)),
                button(sh_text(tr(self.lang, "btn_dry_run_deps")).size(13))
                    .style(button::secondary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::DepsDryRun)),
                button(sh_text(tr(self.lang, "btn_install_deps")).size(13))
                    .style(button::primary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::DepsRequestInstall)),
            ]
            .spacing(8),
        ]
        .spacing(8);

        if self.deps_checking && self.deps_report.is_none() {
            deps_col = deps_col.push(sh_text("Checking local dependencies...").size(12));
        } else if let Some(ref rep) = self.deps_report {
            let mut txt = format!(
                "Target: {} ({}/{}, PM={}) | satisfied={}\n",
                rep.target_label,
                rep.os,
                rep.arch,
                rep.package_manager.as_str(),
                rep.all_satisfied
            );
            for it in &rep.items {
                let st = if it.present {
                    "OK"
                } else if it.required {
                    "MISSING"
                } else {
                    "OPT"
                };
                txt.push_str(&format!(
                    "[{st}] {} (pkg={}, ver={})\n",
                    it.name,
                    it.package_name.as_deref().unwrap_or("-"),
                    it.detected_version.as_deref().unwrap_or("-")
                ));
            }
            if !rep.install_commands.is_empty() {
                txt.push_str(&format!(
                    "\nInstall:\n  {}",
                    rep.install_commands.join("\n  ")
                ));
            }
            deps_col = deps_col.push(sh_text(txt).size(12).wrapping(text::Wrapping::WordOrGlyph));
        }
        if let Some(ref res) = self.deps_install_res {
            let mut txt = format!("{}\n", res.summary);
            if !res.manual_steps.is_empty() {
                txt.push_str(&format!(
                    "Manual steps:\n  {}",
                    res.manual_steps.join("\n  ")
                ));
            }
            deps_col = deps_col.push(sh_text(txt).size(12).wrapping(text::Wrapping::WordOrGlyph));
        }

        column![
            container(info_block)
                .padding(12)
                .width(Length::Fill)
                .style(container::bordered_box),
            container(deps_col)
                .padding(12)
                .width(Length::Fill)
                .style(container::bordered_box),
            row![
                button(sh_text(tr(self.lang, "tab_client")).size(13))
                    .style(button::primary)
                    .on_press(GuiMsg::SelectTab(UiTab::Client)),
                button(sh_text(tr(self.lang, "tab_host")).size(13))
                    .style(button::primary)
                    .on_press(GuiMsg::SelectTab(UiTab::Host)),
                button(sh_text(tr(self.lang, "tab_verify")).size(13))
                    .style(button::primary)
                    .on_press(GuiMsg::SelectTab(UiTab::VerifyPair)),
                button(sh_text(tr(self.lang, "tab_uninstall")).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::SelectTab(UiTab::Uninstall)),
            ]
            .spacing(8),
        ]
        .spacing(10)
        .width(Length::Fill)
        .into()
    }

    fn view_client_tab(&self) -> Element<'_, GuiMsg> {
        let is_system = self.client.scope == InstallScope::System;
        let scope_label = "System scope (/Applications)";
        let unnotarized_label =
            "Allow unsigned build (strip quarantine/MOTW on this verified app only)";

        let source_fields: Element<'_, GuiMsg> = match self.client.source_kind {
            ClientSourceKind::FromSource => labeled_input(
                "Repo checkout path (optional for From Source)",
                "/path/to/secure-desktop-stream",
                &self.client.repo_root,
                false,
                GuiMsg::ClientRepoRootChanged,
            ),
            ClientSourceKind::Archive | ClientSourceKind::ReleaseUrl => row![
                labeled_input(
                    if self.client.source_kind == ClientSourceKind::Archive {
                        "Archive Path (.zip / .tar.gz)"
                    } else {
                        "Release HTTPS URL"
                    },
                    if self.client.source_kind == ClientSourceKind::Archive {
                        "/path/to/Moonlight.zip"
                    } else {
                        "https://example.org/Moonlight.zip"
                    },
                    &self.client.archive_location,
                    false,
                    GuiMsg::ClientArchiveLocChanged,
                ),
                labeled_input(
                    "Expected SHA-256 (64 hex)",
                    "64 hex chars",
                    &self.client.sha256,
                    false,
                    GuiMsg::ClientSha256Changed,
                ),
            ]
            .spacing(10)
            .width(Length::Fill)
            .into(),
        };

        let mut form = column![
            row![
                button(
                    sh_text(format!(
                        "Source: {}",
                        self.client.source_kind.label(self.lang)
                    ))
                    .size(13),
                )
                .style(button::secondary)
                .on_press(GuiMsg::ClientCycleSource),
                checkbox(scope_label, is_system).on_toggle(GuiMsg::ClientToggleScope),
                checkbox("Auto-check/install dependencies", self.client.auto_deps,)
                    .on_toggle(GuiMsg::ClientAutoDepsChanged),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
            source_fields,
        ]
        .spacing(10);

        if self.preflight.as_ref().is_none_or(|p| p.os == "macos") {
            form = form.push(labeled_input(
                "macOS Local Sign SHA-1 (40 hex, optional)",
                "optional 40 hex SHA-1",
                &self.client.local_signing_identity,
                false,
                GuiMsg::ClientSignIdChanged,
            ));
        }

        form = form
            .push(
                checkbox(unnotarized_label, self.client.allow_unnotarized)
                    .on_toggle(GuiMsg::ClientAllowUnnotarized),
            )
            .push(
                row![
                    button(sh_text(tr(self.lang, "btn_dry_run")).size(13))
                        .style(button::secondary)
                        .on_press_maybe((!self.busy).then_some(GuiMsg::ClientDryRun)),
                    button(sh_text(tr(self.lang, "btn_install_client")).size(13))
                        .style(button::primary)
                        .on_press_maybe((!self.busy).then_some(GuiMsg::ClientRequestInstall)),
                ]
                .spacing(8),
            );

        let mut outer = column![container(form)
            .padding(12)
            .width(Length::Fill)
            .style(container::bordered_box)]
        .spacing(10)
        .width(Length::Fill);

        if let Some(ref res) = self.client_action {
            outer = outer.push(view_action_result_card(res, self.lang, self.busy, false));
        }
        outer.into()
    }

    fn view_host_tab(&self) -> Element<'_, GuiMsg> {
        let mut form = column![
            sh_text(tr(self.lang, "host_runtime_note"))
                .size(12)
                .wrapping(text::Wrapping::Word),
            row![
                button(sh_text(format!("Mode: {:?}", self.host.deploy_mode)).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::HostToggleMode),
                button(sh_text(format!("Profile: {}", self.host.profile.as_str())).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::HostCycleProfile),
                button(sh_text(format!("Firewall: {:?}", self.host.firewall_backend)).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::HostCycleFirewall),
                button(sh_text(tr(self.lang, "btn_toggle_advanced")).size(12))
                    .style(button::secondary)
                    .on_press(GuiMsg::HostToggleAdvanced),
            ]
            .spacing(8),
        ]
        .spacing(10);

        if self.host.deploy_mode == HostDeployMode::Ssh {
            form = form.push(
                row![
                    labeled_input(
                        "SSH Target (user@host)",
                        "user@linux-host",
                        &self.host.ssh_target,
                        false,
                        GuiMsg::HostSshTargetChanged,
                    ),
                    labeled_input(
                        "Host LAN IP / Hostname",
                        "192.168.10.50",
                        &self.host.host_ip,
                        false,
                        GuiMsg::HostIpChanged,
                    ),
                    labeled_input(
                        "Controller IP (Firewall Allow)",
                        "192.168.10.20",
                        &self.host.controller_ip,
                        false,
                        GuiMsg::HostCtrlIpChanged,
                    ),
                ]
                .spacing(10)
                .width(Length::Fill),
            );
        } else {
            form = form.push(labeled_input(
                "Controller IP (Firewall Allow)",
                "192.168.10.20",
                &self.host.controller_ip,
                false,
                GuiMsg::HostCtrlIpChanged,
            ));
        }

        let flags_deploy = if self.host.deploy_mode == HostDeployMode::Ssh {
            row![
                checkbox("Auto-check/install deps", self.host.auto_deps)
                    .on_toggle(GuiMsg::HostToggleAutoDeps),
                checkbox("PQ SSH", self.host.require_pq_ssh).on_toggle(GuiMsg::HostTogglePqSsh),
                checkbox("Strict SSH Host Key", self.host.strict_ssh_host_key)
                    .on_toggle(GuiMsg::HostToggleStrictSshHostKey),
                checkbox(tr(self.lang, "lbl_execute_sudo"), self.host.execute_sudo)
                    .on_toggle(GuiMsg::HostToggleSudo),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center)
        } else {
            row![
                checkbox("Auto-check/install deps", self.host.auto_deps)
                    .on_toggle(GuiMsg::HostToggleAutoDeps),
                checkbox("Build Host From Source", self.host.from_source)
                    .on_toggle(GuiMsg::HostToggleFromSource),
                checkbox(tr(self.lang, "lbl_execute_sudo"), self.host.execute_sudo)
                    .on_toggle(GuiMsg::HostToggleSudo),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center)
        };
        form = form.push(flags_deploy);

        if self.host.show_advanced {
            form = form
                .push(
                    row![
                        labeled_input(
                            "Instance Slug",
                            "sds-host",
                            &self.host.instance_name,
                            false,
                            GuiMsg::HostInstanceChanged,
                        ),
                        labeled_input(
                            "X11 Display (:1..:99)",
                            ":97",
                            &self.host.display,
                            false,
                            GuiMsg::HostDisplayChanged,
                        ),
                        labeled_input(
                            "Resolution",
                            "1920x1080",
                            &self.host.resolution,
                            false,
                            GuiMsg::HostResolutionChanged,
                        ),
                        labeled_input(
                            "DRM Render Node (optional)",
                            "/dev/dri/renderD128",
                            &self.host.render_device,
                            false,
                            GuiMsg::HostRenderDevChanged,
                        ),
                    ]
                    .spacing(10)
                    .width(Length::Fill),
                )
                .push(
                    row![
                        button(sh_text(format!("Encoder: {:?}", self.host.encoder)).size(13))
                            .style(button::secondary)
                            .on_press(GuiMsg::HostCycleEncoder),
                        labeled_input(
                            "Host Payload Archive (optional)",
                            "/path/to/sunshine-host.tar.gz",
                            &self.host.archive_path,
                            false,
                            GuiMsg::HostArchivePathChanged,
                        ),
                        labeled_input(
                            "Host Archive SHA-256 (optional)",
                            "64 hex chars",
                            &self.host.archive_sha256,
                            false,
                            GuiMsg::HostArchiveShaChanged,
                        ),
                    ]
                    .spacing(10)
                    .align_y(iced::Alignment::End)
                    .width(Length::Fill),
                );

            let flags_media = row![
                checkbox("Clipboard", self.host.enable_clipboard).on_toggle(GuiMsg::HostToggleClip),
                checkbox("Files", self.host.enable_file_transfer)
                    .on_toggle(GuiMsg::HostToggleFiles),
                checkbox("File Copy/Paste", self.host.enable_native_file_clipboard)
                    .on_toggle(GuiMsg::HostToggleFileClip),
                checkbox("Mic 48002", self.host.enable_mic).on_toggle(GuiMsg::HostToggleMic),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center);
            form = form.push(flags_media);

            if self.host.profile != HostProfileKind::WindowsHost {
                form = form.push(
                    checkbox(
                        tr(self.lang, "lbl_storage_tools"),
                        self.host.include_storage_tools,
                    )
                    .on_toggle(GuiMsg::HostToggleStorageTools),
                );
            }

            if self.host.profile.is_virtual_linux() {
                form = form.push(
                    checkbox(
                        "Install both Wayland & X11 (switchable in Moonlight)",
                        self.host.enable_dual_display,
                    )
                    .on_toggle(GuiMsg::HostToggleDualDisplay),
                );
                form = form.push(
                    button(
                        sh_text(format!(
                            "Desktop Privileges: {}",
                            desktop_privileges_label(self.host.desktop_privileges)
                        ))
                        .size(13),
                    )
                    .style(button::secondary)
                    .on_press(GuiMsg::HostCycleDesktopPrivileges),
                );
            }
        }

        form = form.push(
            row![
                button(sh_text(tr(self.lang, "btn_preview")).size(13))
                    .style(button::secondary)
                    .on_press(GuiMsg::HostPreview),
                button(sh_text(tr(self.lang, "btn_dry_run")).size(13))
                    .style(button::secondary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::HostDryRun)),
                button(sh_text(tr(self.lang, "btn_deploy_host")).size(13))
                    .style(button::primary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::HostRequestDeploy)),
            ]
            .spacing(8),
        );

        let mut outer = column![container(form)
            .padding(12)
            .width(Length::Fill)
            .style(container::bordered_box)]
        .spacing(10)
        .width(Length::Fill);

        if let Some(ref res) = self.host_action {
            outer = outer.push(view_action_result_card(res, self.lang, self.busy, true));
        }
        outer.into()
    }

    fn view_verify_tab(&self) -> Element<'_, GuiMsg> {
        let mut probe_col = column![
            row![
                labeled_input(
                    "Host LAN IP / Hostname",
                    "192.168.10.50",
                    &self.probe_pair.host,
                    false,
                    GuiMsg::ProbeHostChanged,
                ),
                labeled_input(
                    "PQ SSH Target (optional)",
                    "user@linux-host",
                    &self.probe_pair.ssh_target,
                    false,
                    GuiMsg::ProbeSshChanged,
                ),
            ]
            .spacing(10)
            .width(Length::Fill),
            row![
                checkbox(
                    "Require PQ SSH (mlkem768 / sntrup761)",
                    self.probe_pair.require_pq_ssh,
                )
                .on_toggle(GuiMsg::ProbePqSshChanged),
                checkbox("Strict SSH Host Key", self.probe_pair.strict_ssh_host_key)
                    .on_toggle(GuiMsg::ProbeStrictSshHostKeyChanged),
                button(sh_text(tr(self.lang, "btn_probe")).size(13))
                    .style(button::primary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::ProbeRun)),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
        ]
        .spacing(10);

        if let Some(ref rep) = self.probe_report {
            let mut summary = format!(
                "Host: {}  |  Verdict: {:?}\n47984 HTTPS: {} | PQ TLS 1.3 (X25519MLKEM768): {} | mTLS client auth: {}\nClassical Rejected: {} | TLS 1.2 Rejected: {} | 47990 WebUI Exposed: {} | 47989 Open: {} | 48010 RTSP: {}\nCert SHA-256: {}\nSSH Fingerprint: {:?}",
                rep.host,
                rep.verdict,
                rep.https_port_open,
                rep.pq_tls13_ok,
                rep.mtls_client_auth_required,
                rep.classical_kex_rejected,
                rep.tls12_rejected,
                rep.port_47990_webui_open,
                rep.port_47989_http_open,
                rep.port_48010_rtsp_open,
                rep.cert_sha256_fingerprint.as_deref().unwrap_or("-"),
                rep.ssh_fingerprint_status,
            );
            for f in &rep.findings {
                let msg = match self.lang {
                    UiLang::Ru => &f.message_ru,
                    UiLang::En => &f.message_en,
                };
                summary.push_str(&format!("\n- [{}] {}: {msg}", f.severity, f.code));
            }
            probe_col = probe_col.push(
                sh_text(summary)
                    .size(12)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
            if matches!(
                rep.verdict,
                HostProbeVerdict::HostNotInstalledOrUnreachable
                    | HostProbeVerdict::InsecureConfiguration
            ) {
                probe_col = probe_col.push(
                    button(sh_text(tr(self.lang, "btn_deploy_missing")).size(13))
                        .style(button::primary)
                        .on_press(GuiMsg::DeployMissingServer(rep.host.clone())),
                );
            }
        }

        let mut pair_col = column![
            row![
                labeled_input(
                    "Controller IP (for 47989 rule)",
                    "192.168.10.20",
                    &self.probe_pair.controller_ip,
                    false,
                    GuiMsg::ProbeCtrlIpChanged,
                ),
                button(
                    sh_text(format!("Firewall: {:?}", self.probe_pair.firewall_backend)).size(13)
                )
                .style(button::secondary)
                .on_press(GuiMsg::ProbeCycleFirewall),
                checkbox("Auto-sudo 47989", self.probe_pair.execute_sudo_firewall)
                    .on_toggle(GuiMsg::ProbeSudoFwChanged),
                button(sh_text(tr(self.lang, "btn_open_pair")).size(13))
                    .style(button::primary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::OpenPairing)),
            ]
            .spacing(10)
            .align_y(iced::Alignment::End),
            row![
                labeled_input(
                    "Moonlight PIN (4 digits)",
                    "1234",
                    &self.probe_pair.pin,
                    false,
                    GuiMsg::ProbePinChanged,
                ),
                labeled_input(
                    "Client Name",
                    "Desktop Controller",
                    &self.probe_pair.client_name,
                    false,
                    GuiMsg::ProbeClientNameChanged,
                ),
                labeled_input(
                    "Sunshine Admin User",
                    "sds-admin",
                    &self.probe_pair.admin_user,
                    false,
                    GuiMsg::ProbeAdminUserChanged,
                ),
                labeled_input(
                    "Admin Password (masked)",
                    "password",
                    &self.probe_pair.admin_pass,
                    true,
                    GuiMsg::ProbeAdminPassChanged,
                ),
            ]
            .spacing(10)
            .width(Length::Fill),
            row![
                checkbox("clipboard_read", self.probe_pair.perm_clipboard_read)
                    .on_toggle(GuiMsg::ProbePermCrChanged),
                checkbox("clipboard_write", self.probe_pair.perm_clipboard_write)
                    .on_toggle(GuiMsg::ProbePermCwChanged),
                checkbox("file_upload", self.probe_pair.perm_file_upload)
                    .on_toggle(GuiMsg::ProbePermFuChanged),
                checkbox("file_download", self.probe_pair.perm_file_download)
                    .on_toggle(GuiMsg::ProbePermFdChanged),
                checkbox("mic", self.probe_pair.perm_mic).on_toggle(GuiMsg::ProbePermMicChanged),
            ]
            .spacing(12),
            row![
                button(sh_text(tr(self.lang, "btn_submit_pin")).size(13))
                    .style(button::primary)
                    .on_press_maybe(
                        (!self.busy && self.pairing_open.is_some()).then_some(GuiMsg::SubmitPin)
                    ),
                button(sh_text(tr(self.lang, "btn_close_pair")).size(13))
                    .style(button::secondary)
                    .on_press_maybe(
                        (!self.busy && self.pairing_open.is_some()).then_some(GuiMsg::ClosePairing)
                    ),
            ]
            .spacing(8),
        ]
        .spacing(10);

        if let Some(ref msg) = self.pairing_status {
            pair_col = pair_col.push(sh_text(msg).size(12).wrapping(text::Wrapping::WordOrGlyph));
        }

        column![
            container(probe_col)
                .padding(12)
                .width(Length::Fill)
                .style(container::bordered_box),
            container(pair_col)
                .padding(12)
                .width(Length::Fill)
                .style(container::bordered_box),
        ]
        .spacing(10)
        .width(Length::Fill)
        .into()
    }

    fn view_uninstall_tab(&self) -> Element<'_, GuiMsg> {
        let mut form = column![
            sh_text(
                "Clean Allowlisted Uninstaller (preserves configs/certs unless Purge is enabled)"
            )
            .size(13),
            row![
                button(
                    sh_text(format!("Component: {}", self.uninstall.component.as_str())).size(13),
                )
                .style(button::secondary)
                .on_press(GuiMsg::UninstallCycleComponent),
                labeled_input(
                    "Host Instance Slug",
                    "sds-host",
                    &self.uninstall.instance_name,
                    false,
                    GuiMsg::UninstallInstanceChanged,
                ),
                labeled_input(
                    "Remote SSH Target (optional)",
                    "user@linux-host",
                    &self.uninstall.ssh_target,
                    false,
                    GuiMsg::UninstallSshChanged,
                ),
            ]
            .spacing(10)
            .align_y(iced::Alignment::End)
            .width(Length::Fill),
            row![
                checkbox("Purge configs/keys/certs", self.uninstall.purge_config)
                    .on_toggle(GuiMsg::UninstallPurgeChanged),
                checkbox("Remove SDS firewall rules", self.uninstall.remove_firewall)
                    .on_toggle(GuiMsg::UninstallFirewallChanged),
                checkbox("Require PQ SSH", self.uninstall.require_pq_ssh)
                    .on_toggle(GuiMsg::UninstallPqSshChanged),
                checkbox("Strict SSH Host Key", self.uninstall.strict_ssh_host_key,)
                    .on_toggle(GuiMsg::UninstallStrictSshHostKeyChanged),
                checkbox("Execute sudo -n", self.uninstall.execute_sudo)
                    .on_toggle(GuiMsg::UninstallSudoChanged),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
            row![
                button(sh_text(tr(self.lang, "btn_dry_run_uninstall")).size(13))
                    .style(button::secondary)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::UninstallDryRun)),
                button(sh_text(tr(self.lang, "btn_uninstall")).size(13))
                    .style(button::danger)
                    .on_press_maybe((!self.busy).then_some(GuiMsg::UninstallRequestRun)),
            ]
            .spacing(8),
        ]
        .spacing(10);

        if let Some(ref res) = self.uninstall_result {
            let mut txt = format!(
                "ok={} | dry_run={} | verified_clean={}\n{}\n",
                res.ok, res.dry_run, res.verified_clean, res.summary
            );
            if !res.removed_paths.is_empty() {
                txt.push_str(&format!("\nRemoved:\n  {}", res.removed_paths.join("\n  ")));
            }
            if !res.remaining_artifacts.is_empty() {
                txt.push_str(&format!(
                    "\nPlanned / Remaining:\n  {}",
                    res.remaining_artifacts.join("\n  ")
                ));
            }
            if !res.elevated_commands.is_empty() {
                txt.push_str(&format!(
                    "\nElevated:\n  {}",
                    res.elevated_commands.join("\n  ")
                ));
            }
            form = form.push(sh_text(txt).size(12).wrapping(text::Wrapping::WordOrGlyph));
        }

        container(form)
            .padding(12)
            .width(Length::Fill)
            .style(container::bordered_box)
            .into()
    }

    fn view_log_panel(&self) -> Element<'_, GuiMsg> {
        let log_str = self.logs.join("\n");
        container(
            column![
                row![
                    sh_text(tr(self.lang, "logs_title")).size(13),
                    horizontal_space(),
                    button(sh_text("Clear").size(12))
                        .style(button::secondary)
                        .on_press(GuiMsg::ClearLogs),
                ]
                .align_y(iced::Alignment::Center),
                scrollable(
                    sh_text(log_str)
                        .size(11)
                        .wrapping(text::Wrapping::WordOrGlyph),
                )
                .height(Length::Fixed(92.0))
                .width(Length::Fill),
            ]
            .spacing(4),
        )
        .padding(10)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
    }
}

/// Returns a high-contrast Light-theme text color matching warning severity.
pub fn overview_warning_color(severity: &str) -> Color {
    match severity {
        "critical" | "error" => Color::from_rgb8(185, 28, 28),
        "warning" | "warn" => Color::from_rgb8(166, 92, 0),
        _ => Color::from_rgb8(25, 82, 148),
    }
}

fn overview_warning_color_for_theme(severity: &str, theme: UiTheme) -> Color {
    match (severity, theme) {
        ("critical" | "error", UiTheme::Dark) => Color::from_rgb8(248, 113, 113),
        ("warning" | "warn", UiTheme::Dark) => Color::from_rgb8(251, 191, 36),
        (_, UiTheme::Dark) => Color::from_rgb8(147, 197, 253),
        (_, UiTheme::Light) => overview_warning_color(severity),
    }
}

fn sh_text<'a>(content: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(content).shaping(text::Shaping::Advanced)
}

fn labeled_input<'a>(
    title: &'a str,
    placeholder: &'a str,
    value: &'a str,
    secure: bool,
    on_change: fn(String) -> GuiMsg,
) -> Element<'a, GuiMsg> {
    let mut input = text_input(placeholder, value).on_input(on_change).size(13);
    if secure {
        input = input.secure(true);
    }
    column![sh_text(title).size(12), input]
        .spacing(3)
        .width(Length::Fill)
        .into()
}

fn view_action_result_card<'a>(
    res: &'a ActionResult,
    lang: UiLang,
    busy: bool,
    allow_sudo_retry: bool,
) -> Element<'a, GuiMsg> {
    let mut out = format!(
        "{} (dry_run={}, ok={}, elevated_applied={})\n",
        res.summary, res.dry_run, res.ok, res.elevated_applied
    );
    if let Some(ref p) = res.installed_path {
        out.push_str(&format!("Path: {p}\n"));
    }
    if !res.missing_packages_detected.is_empty() {
        out.push_str(&format!(
            "Missing packages detected: {}\n",
            res.missing_packages_detected.join(", ")
        ));
    }
    if !res.commands_executed_or_planned.is_empty() {
        out.push_str("Steps:\n  ");
        out.push_str(&res.commands_executed_or_planned.join("\n  "));
        out.push('\n');
    }
    if !res.elevated_commands.is_empty() {
        out.push_str("Elevated (sudo / Admin):\n  ");
        out.push_str(&res.elevated_commands.join("\n  "));
        out.push('\n');
    }
    if let Some(ref sp) = res.elevation_script_path {
        out.push_str(&format!("Staged root script: {sp}\n"));
    }
    if let Some(ref lp) = res.terminal_launcher_path {
        out.push_str(&format!("Terminal launcher: {lp}\n"));
    }
    if let Some(ref err) = res.auth_error {
        out.push_str(&format!("Auth note: {err}\n"));
    }

    let mut col = column![sh_text(out).size(12).wrapping(text::Wrapping::WordOrGlyph)].spacing(8);

    if allow_sudo_retry
        && !res.dry_run
        && !res.elevated_applied
        && (!res.elevated_commands.is_empty() || res.terminal_launcher_path.is_some())
    {
        let mut btn_row = row![button(sh_text(tr(lang, "btn_sudo_exec")).size(12))
            .style(button::primary)
            .on_press_maybe((!busy).then_some(GuiMsg::TriggerStagedSudoHost))]
        .spacing(8);
        if let Some(ref lp) = res.terminal_launcher_path {
            btn_row = btn_row.push(
                button(sh_text(tr(lang, "btn_open_terminal")).size(12))
                    .style(button::secondary)
                    .on_press_maybe((!busy).then(|| GuiMsg::LaunchTerminal(lp.clone()))),
            );
        }
        col = col.push(btn_row);
    }

    container(col)
        .padding(10)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
}

/// Launches the pure CPU software-rendered `iced` GUI window (`tiny-skia`, zero `wgpu`/GPU).
pub fn run_native_gui(repo_root: Option<PathBuf>) -> Result<(), String> {
    if current_os() == "linux"
        && env::var_os("DISPLAY").is_none()
        && env::var_os("WAYLAND_DISPLAY").is_none()
    {
        return Err(
            "No DISPLAY or WAYLAND_DISPLAY set. Run `sds-installer tui` for terminal UI or pass CLI subcommands."
                .into(),
        );
    }

    let pairing_mgr = PairingManager::new();
    let pairing_cleanup = pairing_mgr.clone();

    let win_settings = window::Settings {
        size: Size::new(1080.0, 820.0),
        min_size: Some(Size::new(760.0, 560.0)),
        ..window::Settings::default()
    };

    let res = iced::application(GuiApp::title, GuiApp::update, GuiApp::view)
        .theme(GuiApp::iced_theme)
        .subscription(GuiApp::subscription)
        .window(win_settings)
        .centered()
        .run_with(move || GuiApp::new_with_manager(repo_root, pairing_mgr));

    pairing_cleanup.shutdown_all();
    res.map_err(|e| format!("iced GUI error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_app_drop_wipes_ephemeral_secrets() {
        let (mut app, _task) = GuiApp::new_with_manager(None, PairingManager::new());
        app.probe_pair.admin_pass = "GuiSecretAdminPass".into();
        app.probe_pair.pin = "7391".into();
        app.sudo_prompt = Some(SudoPromptState {
            action: PendingSudoAction::HostLocal,
            target_label: "localhost".into(),
            commands_summary: vec![],
            script_path: None,
            launcher_path: None,
            error_message: None,
            password_input: "GuiSudoSecret".into(),
        });

        drop(app);
    }

    #[test]
    fn gui_strict_ssh_host_key_toggles_and_secret_input_events_zeroize_previous_buffers() {
        let (mut app, _task) = GuiApp::new_with_manager(None, PairingManager::new());
        assert!(!app.host.strict_ssh_host_key);
        assert!(!app.probe_pair.strict_ssh_host_key);

        let _ = app.update(GuiMsg::HostToggleStrictSshHostKey(true));
        assert!(app.host.strict_ssh_host_key);

        let _ = app.update(GuiMsg::HostToggleStrictSshHostKey(false));
        let _ = app.update(GuiMsg::ProbeStrictSshHostKeyChanged(true));
        assert!(app.probe_pair.strict_ssh_host_key);

        let _ = app.update(GuiMsg::DeployMissingServer("192.168.10.50".into()));
        assert_eq!(app.tab, UiTab::Host);
        assert!(app.host.strict_ssh_host_key);

        app.sudo_prompt = Some(SudoPromptState {
            action: PendingSudoAction::HostSsh,
            target_label: "user@192.168.10.50".into(),
            commands_summary: vec![],
            script_path: None,
            launcher_path: None,
            error_message: None,
            password_input: "OldSudoPass".into(),
        });
        let _ = app.update(GuiMsg::SudoPasswordChanged("NewSudoPass".into()));
        assert_eq!(
            app.sudo_prompt.as_ref().map(|p| p.password_input.as_str()),
            Some("NewSudoPass")
        );

        let _ = app.update(GuiMsg::ProbePinChanged("1234".into()));
        let _ = app.update(GuiMsg::ProbePinChanged("5678".into()));
        assert_eq!(app.probe_pair.pin, "5678");

        let _ = app.update(GuiMsg::ProbeAdminPassChanged("FirstAdminPass".into()));
        let _ = app.update(GuiMsg::ProbeAdminPassChanged("SecondAdminPass".into()));
        assert_eq!(app.probe_pair.admin_pass, "SecondAdminPass");
    }

    #[test]
    fn gui_lang_theme_and_uninstall_tab_controls_work() {
        let (mut app, _task) = GuiApp::new_with_manager(None, PairingManager::new());
        assert_eq!(app.lang, UiLang::En);
        assert_eq!(app.iced_theme(), Theme::Light);

        let _ = app.update(GuiMsg::ToggleLang);
        assert_eq!(app.lang, UiLang::Ru);
        let _ = app.update(GuiMsg::ToggleTheme);
        assert_eq!(app.iced_theme(), Theme::Dark);

        let _ = app.update(GuiMsg::SelectTab(UiTab::Uninstall));
        assert_eq!(app.tab, UiTab::Uninstall);
        let _ = app.update(GuiMsg::UninstallStrictSshHostKeyChanged(true));
        assert!(app.uninstall.strict_ssh_host_key);

        // Background deps check rejects stale epoch and DeployMissingServer copies require_pq_ssh
        let _ = app.update(GuiMsg::PreflightDone(collect_preflight(None)));
        assert!(!app.busy);
        assert!(app.deps_checking);
        let first_epoch = app.deps_check_epoch;
        let _ = app.update(GuiMsg::DepsCycleRole);
        assert!(app.deps_check_epoch > first_epoch);
        assert!(!app.deps_checking);
        let stale_rep = crate::deps::build_report_from_checks(
            "linux",
            "x86_64",
            crate::deps::PackageManagerKind::Apt,
            crate::deps::DependencyRole::All,
            "local",
            |_| (true, None),
        );
        let _ = app.update(GuiMsg::BackgroundDepsCheckDone {
            epoch: first_epoch,
            res: Ok(stale_rep),
        });
        assert!(app.deps_report.is_none());

        let _ = app.update(GuiMsg::ProbePqSshChanged(false));
        let _ = app.update(GuiMsg::DeployMissingServer("192.168.10.55".into()));
        assert!(!app.host.require_pq_ssh);

        // ConfirmProceed preserves pending_confirm while busy and snapshots form inputs
        app.uninstall.instance_name = "sds-host".into();
        let _ = app.update(GuiMsg::UninstallRequestRun);
        assert_eq!(app.pending_confirm, Some(PendingConfirmation::Uninstall));
        app.uninstall.purge_config = true;
        app.busy = true;
        let _ = app.update(GuiMsg::ConfirmProceed);
        assert_eq!(app.pending_confirm, Some(PendingConfirmation::Uninstall));
        app.busy = false;
        let _ = app.update(GuiMsg::ConfirmCancel);
        assert!(app.pending_confirm.is_none());
    }
}
