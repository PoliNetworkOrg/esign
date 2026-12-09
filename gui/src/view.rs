use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AnyElement, ClickEvent, Context, Div, FontWeight, Image, ImageFormat, Rgba, SharedString,
    Stateful, Subscription, Window, WindowAppearance, div, img, prelude::*, px, rgb, rgba,
};

use crate::api::{self, AppState};
use crate::{CloseWindow, VERSION, service};

/// How often the window asks the service: often enough to follow a reader being plugged in. The service answers
/// from the card reader without waking the CIE middleware.
const POLL: Duration = Duration::from_secs(3);
/// While an update downloads or installs.
const POLL_FAST: Duration = Duration::from_secs(1);

/// CIE ID's middleware is for Intel Macs only: on Apple Silicon it runs through Rosetta, and launching a process under
/// Rosetta makes macOS warn that the app will not open in macOS 28. The service loads it only when it comes first.
const ROSETTA_NOT_USED: &str = "CIE ID's middleware is for Intel Macs only and would need Rosetta, which macOS 28 removes. The built-in method signs without it.";
const ROSETTA_IN_USE: &str = "CIE ID's middleware is for Intel Macs only and runs through Rosetta, so macOS warns that PoliNetwork eSign will not open in macOS 28. Switch to the built-in method in Advanced to stop it.";

#[derive(Clone, Copy)]
struct Theme {
    bg: Rgba,
    surface: Rgba,
    line: Rgba,
    fg: Rgba,
    muted: Rgba,
    accent: Rgba,
    accent_hover: Rgba,
    on_accent: Rgba,
    hover: Rgba,
    ok: Rgba,
    warn: Rgba,
    bad: Rgba,
}

impl Theme {
    // The status page's colors (internal/server/web/assets/style.css).
    fn of(window: &Window) -> Self {
        match window.appearance() {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Theme {
                bg: rgb(0x060e16),
                surface: rgb(0x121b25),
                line: rgba(0xffffff1a),
                fg: rgb(0xf2f4f7),
                muted: rgb(0x9da6ae),
                accent: rgb(0x619cf1),
                accent_hover: rgb(0x95c0fe),
                on_accent: rgb(0x060e16),
                hover: rgba(0xffffff12),
                ok: rgb(0x7ee29c),
                warn: rgb(0xffc27a),
                bad: rgb(0xffaaa3),
            },
            _ => Theme {
                bg: rgb(0xf6f7f9),
                surface: rgb(0xffffff),
                line: rgba(0x121b251a),
                fg: rgb(0x121b25),
                muted: rgb(0x58626c),
                accent: rgb(0x1156ae),
                accent_hover: rgb(0x0a448e),
                on_accent: rgb(0xffffff),
                hover: rgba(0x121b250d),
                ok: rgb(0x00642b),
                warn: rgb(0x774500),
                bad: rgb(0x8c2d28),
            },
        }
    }
}

enum Conn {
    /// Waiting for the first answer.
    Connecting,
    /// `esign setup` runs: registers this copy and starts the service.
    SettingUp,
    Running(Box<AppState>),
    Failed(String),
}

pub struct Main {
    port: u16,
    conn: Conn,
    /// Whether this window already ran `esign setup`: once is enough.
    set_up: bool,
    /// An action in progress, shown on its button.
    pending: Option<&'static str>,
    /// The last action's error.
    error: Option<String>,
    advanced: bool,
    logo: Arc<Image>,
    _appearance: Subscription,
}

impl Main {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let this = Main {
            port: api::configured_port(),
            conn: Conn::Connecting,
            set_up: false,
            pending: None,
            error: None,
            advanced: false,
            logo: Arc::new(Image::from_bytes(
                ImageFormat::Png,
                include_bytes!("../../internal/server/web/assets/logo.png").to_vec(),
            )),
            _appearance: appearance,
        };
        cx.spawn(async move |this, cx| {
            loop {
                let Ok(port) = this.read_with(cx, |v, _| v.port) else {
                    break;
                };
                let res = cx
                    .background_executor()
                    .spawn(async move { api::app(port) })
                    .await;
                let Ok(fast) = this.update(cx, |v, cx| v.apply(res, cx)) else {
                    break;
                };
                cx.background_executor()
                    .timer(if fast { POLL_FAST } else { POLL })
                    .await;
            }
        })
        .detach();
        this
    }

    /// Takes a poll's answer; returns whether to poll again soon.
    fn apply(&mut self, res: Result<AppState, api::Error>, cx: &mut Context<Self>) -> bool {
        if matches!(self.conn, Conn::SettingUp) {
            return false;
        }
        match res {
            Ok(st) => {
                // A service older than this window: this copy was just installed over an older one.
                let older = matches!((api::parse_version(&st.version), api::parse_version(VERSION)), (Some(s), Some(w)) if s < w);
                if older && !self.set_up {
                    self.setup(cx);
                    return false;
                }
                let fast = st.update.as_ref().is_some_and(|u| {
                    matches!(u.status.as_str(), "checking" | "downloading" | "installing")
                });
                self.conn = Conn::Running(Box::new(st));
                cx.notify();
                fast
            }
            // Nothing runs, or a version from before the app, which setup replaces.
            Err(api::Error::NotRunning | api::Error::Outdated) if !self.set_up => {
                self.setup(cx);
                false
            }
            Err(e) => {
                // Keep showing the last state through a single missed poll, such as the service restarting.
                if !matches!(self.conn, Conn::Running(_)) || !matches!(e, api::Error::NotRunning) {
                    self.conn = Conn::Failed(e.to_string());
                }
                cx.notify();
                false
            }
        }
    }

    fn setup(&mut self, cx: &mut Context<Self>) {
        self.set_up = true;
        self.conn = Conn::SettingUp;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async { service::run(&["setup"]) })
                .await;
            let _ = this.update(cx, |v, cx| {
                v.port = api::configured_port();
                v.conn = match res {
                    Ok(()) => Conn::Connecting,
                    Err(e) => Conn::Failed(e),
                };
                v.refresh(cx);
            });
        })
        .detach();
    }

    /// Polls once now, after an action.
    fn refresh(&mut self, cx: &mut Context<Self>) {
        let port = self.port;
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { api::app(port) })
                .await;
            let _ = this.update(cx, |v, cx| {
                v.apply(res, cx);
            });
        })
        .detach();
    }

    /// Sends a request to the service and shows its error, if any.
    fn post(
        &mut self,
        label: &'static str,
        path: &'static str,
        body: String,
        cx: &mut Context<Self>,
    ) {
        if self.pending.is_some() {
            return;
        }
        self.pending = Some(label);
        self.error = None;
        cx.notify();
        let port = self.port;
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { api::post(port, path, &body) })
                .await;
            let _ = this.update(cx, |v, cx| {
                v.pending = None;
                v.error = res.err().map(|e| e.to_string());
                v.refresh(cx);
            });
        })
        .detach();
    }

    fn set_strategy(&mut self, strategy: &'static str, cx: &mut Context<Self>) {
        self.post(
            "strategy",
            "/api/settings",
            format!(r#"{{"strategy":"{strategy}"}}"#),
            cx,
        );
    }
}

// Elements.

fn section(t: Theme, title: &str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_4()
        .rounded(px(10.))
        .bg(t.surface)
        .border_1()
        .border_color(t.line)
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted)
                .child(title.to_uppercase()),
        )
}

/// A status line: a colored dot, a title and an explanation.
fn status(t: Theme, color: Rgba, title: impl Into<SharedString>, detail: Option<String>) -> Div {
    div()
        .flex()
        .gap_2()
        .items_start()
        .child(
            div()
                .mt(px(6.))
                .size(px(8.))
                .flex_none()
                .rounded_full()
                .bg(color),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .min_w_0()
                .child(div().font_weight(FontWeight::MEDIUM).child(title.into()))
                .children(detail.map(|d| div().text_sm().text_color(t.muted).child(d))),
        )
}

fn row(t: Theme, label: &str, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .justify_between()
        .gap_4()
        .text_sm()
        .child(div().text_color(t.muted).child(label.to_string()))
        .child(div().text_right().child(value.into()))
}

fn button(
    t: Theme,
    id: &'static str,
    label: impl Into<SharedString>,
    primary: bool,
    enabled: bool,
) -> Stateful<Div> {
    let b = div()
        .id(id)
        .px_3()
        .py_1p5()
        .rounded(px(7.))
        .text_sm()
        .font_weight(FontWeight::MEDIUM)
        .child(label.into());
    let b = if primary {
        b.bg(t.accent).text_color(t.on_accent)
    } else {
        b.border_1().border_color(t.line).text_color(t.fg)
    };
    if !enabled {
        return b.opacity(0.5);
    }
    b.cursor_pointer().hover(move |s| {
        if primary {
            s.bg(t.accent_hover)
        } else {
            s.bg(t.hover)
        }
    })
}

/// A radio option or a checkbox.
fn choice(
    t: Theme,
    id: &'static str,
    selected: bool,
    round: bool,
    title: &str,
    detail: &str,
    enabled: bool,
) -> Stateful<Div> {
    let mark = div()
        .mt(px(2.))
        .size(px(16.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .border_1()
        .border_color(if selected { t.accent } else { t.muted });
    let mark = if round {
        mark.rounded_full()
    } else {
        mark.rounded(px(4.))
    };
    let mark = if selected {
        mark.child(
            div()
                .size(px(8.))
                .bg(t.accent)
                .when(round, |d| d.rounded_full())
                .when(!round, |d| d.rounded(px(2.))),
        )
    } else {
        mark
    };
    let c = div()
        .id(id)
        .flex()
        .gap_2()
        .items_start()
        .p_2()
        .rounded(px(7.))
        .child(mark)
        .child(
            div()
                .flex()
                .flex_col()
                .min_w_0()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .child(title.to_string()),
                )
                .when(!detail.is_empty(), |d| {
                    d.child(
                        div()
                            .text_xs()
                            .text_color(t.muted)
                            .child(detail.to_string()),
                    )
                }),
        );
    if enabled {
        c.cursor_pointer().hover(move |s| s.bg(t.hover))
    } else {
        c.opacity(0.6)
    }
}

/// The name users know a provider by.
fn method_name(provider: &str) -> &'static str {
    match provider {
        "cie" => "Built-in",
        "cie-mw" => "CIE middleware (CIE ID)",
        "opencie" => "OpenCIE",
        "soft" => "Test token (not valid)",
        _ => "Unknown",
    }
}

impl Main {
    fn reader(&self, t: Theme, st: &AppState) -> Div {
        let s = section(t, "Card reader");
        if st.busy {
            return s.child(status(
                t,
                t.accent,
                "Signing in progress",
                Some("The card is in use.".into()),
            ));
        }
        let mut readers: Vec<&str> = st
            .providers
            .iter()
            .flat_map(|p| p.readers.iter().map(|r| r.trim()))
            .collect();
        readers.dedup();
        let any_reader =
            !readers.is_empty() || st.providers.iter().any(|p| p.card_present.is_some());
        let no_reader = st.providers.iter().any(|p| p.problem == "no_reader");
        let s = if readers.is_empty() && (no_reader || !any_reader) {
            s.child(status(
                t,
                t.bad,
                "No reader connected",
                Some("Connect a smart-card reader, or an NFC reader, to this computer.".into()),
            ))
        } else {
            s.child(status(
                t,
                t.ok,
                "Reader connected",
                Some(readers.join(", ")).filter(|r| !r.is_empty()),
            ))
        };
        let card = match st.card.as_str() {
            "present" => status(
                t,
                t.ok,
                "CIE ready",
                Some("Your card is on the reader.".into()),
            ),
            "unknown" => status(
                t,
                t.warn,
                "Card not checked",
                Some("The method in use cannot tell whether the card is there.".into()),
            ),
            _ if readers.is_empty() && no_reader => return s,
            _ => {
                let unsupported = st
                    .providers
                    .iter()
                    .find(|p| p.problem == "card_unsupported" || p.problem == "card_untrusted");
                match unsupported {
                    Some(p) => status(t, t.bad, "Card not recognised", Some(p.detail.clone())),
                    None => status(
                        t,
                        t.warn,
                        "No card",
                        Some("Put your CIE on the reader.".into()),
                    ),
                }
            }
        };
        s.child(card)
    }

    fn method(&self, t: Theme, st: &AppState) -> Div {
        let s = section(t, "Signing method");
        let strategy = st
            .settings
            .as_ref()
            .map(|s| s.strategy.as_str())
            .unwrap_or("builtin");
        let preferred = if strategy == "middleware" {
            "CIE middleware first"
        } else {
            "Built-in first (recommended)"
        };
        let s = if st.busy {
            s
        } else if st.signing.is_empty() {
            s.child(status(
                t,
                t.warn,
                "None ready yet",
                Some("A signature starts once a reader and a CIE are found.".into()),
            ))
        } else {
            let detail = match st.signing.as_str() {
                "cie" => "Talks to the card directly: no other software or permission needed.",
                "cie-mw" => "Uses the official middleware installed with CIE ID.",
                "opencie" => "Uses the OpenCIE middleware.",
                _ => "",
            };
            s.child(status(
                t,
                t.ok,
                method_name(&st.signing),
                Some(detail.into()).filter(|d: &String| !d.is_empty()),
            ))
        };
        s.child(row(t, "Order", preferred))
    }

    fn middleware(&self, t: Theme, st: &AppState, cx: &mut Context<Self>) -> Div {
        let s = section(t, "CIE middleware");
        let in_use = st
            .settings
            .as_ref()
            .is_some_and(|s| s.strategy == "middleware");
        let mw = st.provider("cie-mw");
        if let Some(p) = mw.filter(|p| p.problem == "access_denied") {
            let fix = cfg!(target_os = "macos");
            return s
                .child(status(t, t.warn, "Blocked by macOS", Some(format!("{} Turn on PoliNetwork eSign in Full Disk Access, or switch back to the built-in method.", p.detail))))
                .when(fix, |s| {
                    s.child(div().flex().child(button(t, "privacy", "Open Privacy Settings", false, true).on_click(cx.listener(
                        |this, _: &ClickEvent, _, cx| this.post("privacy", "/api/privacy-settings", "{}".into(), cx),
                    ))))
                });
        }
        if st.middleware.is_empty() {
            let detail = if in_use {
                "Install CIE ID to use it, or switch back to the built-in method in Advanced."
            } else {
                "Not needed: the built-in method signs without it. PoliNetwork eSign works next to CIE ID if you install it."
            };
            return s.child(status(
                t,
                if in_use { t.bad } else { t.muted },
                "Not installed",
                Some(detail.into()),
            ));
        }
        if st.middleware_rosetta && !in_use {
            return s.child(status(
                t,
                t.muted,
                "Installed, not used",
                Some(ROSETTA_NOT_USED.into()),
            ));
        }
        let (color, title, detail) = match mw {
            Some(p) if p.available => (t.ok, "Installed and working", String::new()),
            Some(p) if p.problem == "not_paired" => (t.warn, "Installed, card not paired", p.detail.clone()),
            Some(p) if !p.detail.is_empty() => (t.warn, "Installed, not working", p.detail.clone()),
            _ if in_use => (t.ok, "Installed", String::new()),
            _ => (t.ok, "Installed", "Used only when the built-in method cannot sign. CIE ID and PoliNetwork eSign share the reader.".into()),
        };
        s.child(status(
            t,
            color,
            title,
            Some(detail).filter(|d| !d.is_empty()),
        ))
        .when(st.middleware_rosetta, |s| {
            s.child(status(
                t,
                t.warn,
                "Needs Rosetta",
                Some(ROSETTA_IN_USE.into()),
            ))
        })
        .child(
            div()
                .text_xs()
                .text_color(t.muted)
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .child(st.middleware.clone()),
        )
    }

    fn updates(&self, t: Theme, st: &AppState, cx: &mut Context<Self>) -> Div {
        let s = section(t, "Version and updates").child(row(t, "Version", st.version.clone()));
        let Some(u) = st.update.as_ref() else {
            return s;
        };
        let latest = u.latest.clone();
        let (color, title, detail): (Rgba, String, Option<String>) = match u.status.as_str() {
            "disabled" => (
                t.muted,
                "Development build".into(),
                Some("Updates are off.".into()),
            ),
            "checking" => (t.accent, "Checking for updates…".into(), None),
            "current" => (t.ok, "Up to date".into(), None),
            "available" if u.installable => (t.accent, format!("{latest} is available"), None),
            "available" => (
                t.accent,
                format!("{latest} is available"),
                Some(u.reason.clone()),
            ),
            "downloading" => (t.accent, format!("Downloading {latest}…"), None),
            "waiting" => (
                t.accent,
                format!("{latest} is ready"),
                Some("It installs when the signature in progress ends.".into()),
            ),
            "installing" => (
                t.accent,
                format!("Installing {latest}…"),
                Some("PoliNetwork eSign restarts by itself.".into()),
            ),
            "failed" => (t.bad, "The update failed".into(), Some(u.error.clone())),
            _ => (t.muted, "Not checked yet".into(), None),
        };
        let s = s.child(status(t, color, title, detail.filter(|d| !d.is_empty())));
        if u.status == "disabled" {
            return s;
        }
        let working = matches!(
            u.status.as_str(),
            "checking" | "downloading" | "waiting" | "installing"
        );
        let available = u.status == "available" || (u.status == "failed" && !latest.is_empty());
        let mut buttons = div().flex().flex_wrap().gap_2();
        if available && u.installable {
            buttons = buttons.child(
                button(t, "install", format!("Install {latest}"), true, !working).on_click(
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.post(
                            "install",
                            "/api/update",
                            r#"{"action":"install"}"#.into(),
                            cx,
                        )
                    }),
                ),
            );
        } else if available {
            let page = u.page.clone();
            buttons = buttons.child(
                button(t, "download", "Download", true, true)
                    .on_click(move |_: &ClickEvent, _, _| service::open_url(&page)),
            );
        }
        buttons = buttons.child(
            button(
                t,
                "check",
                if self.pending == Some("check") {
                    "Checking…"
                } else {
                    "Check now"
                },
                false,
                !working,
            )
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.post("check", "/api/update", r#"{"action":"check"}"#.into(), cx)
            })),
        );
        let auto = st.settings.as_ref().is_some_and(|s| s.auto_update);
        let can_auto = u.installable;
        s.child(buttons).child(
            choice(
                t,
                "auto",
                auto && can_auto,
                false,
                "Install updates automatically",
                if can_auto {
                    "Never during a signature."
                } else {
                    ""
                },
                can_auto,
            )
            .when(can_auto, |c| {
                c.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.post(
                        "auto",
                        "/api/settings",
                        format!(r#"{{"autoUpdate":{}}}"#, !auto),
                        cx,
                    )
                }))
            }),
        )
    }

    fn advanced(&self, t: Theme, st: &AppState, cx: &mut Context<Self>) -> Div {
        let open = self.advanced;
        let head = div()
            .id("advanced")
            .flex()
            .justify_between()
            .cursor_pointer()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.muted)
                    .child("ADVANCED"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(t.muted)
                    .child(if open { "Hide" } else { "Show" }),
            )
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.advanced = !this.advanced;
                cx.notify();
            }));
        let s = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_4()
            .rounded(px(10.))
            .bg(t.surface)
            .border_1()
            .border_color(t.line)
            .child(head);
        if !open {
            return s;
        }
        let settings = st.settings.clone().unwrap_or_default();
        let enabled = !settings.strategy_fixed && self.pending.is_none();
        let s = s
            .child(div().text_sm().font_weight(FontWeight::MEDIUM).child("Default signing method"))
            .child(
                choice(
                    t,
                    "builtin",
                    settings.strategy != "middleware",
                    true,
                    "Built-in (recommended)",
                    "Signs through the card reader directly. No CIE ID, no pairing, no extra permissions; the middleware is a fallback.",
                    enabled,
                )
                .when(enabled, |c| c.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.set_strategy("builtin", cx)))),
            )
            .child(
                choice(
                    t,
                    "middleware",
                    settings.strategy == "middleware",
                    true,
                    "CIE middleware first",
                    if st.middleware_rosetta {
                        "Uses the middleware installed with CIE ID, after pairing the card in CIE ID. On macOS it needs Full Disk Access. On this Mac it runs through Rosetta, which macOS 28 removes."
                    } else {
                        "Uses the middleware installed with CIE ID, after pairing the card in CIE ID. On macOS it needs Full Disk Access."
                    },
                    enabled,
                )
                .when(enabled, |c| c.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.set_strategy("middleware", cx)))),
            );
        let s =
            if settings.strategy_fixed {
                s.child(div().text_xs().text_color(t.muted).child(
                    "The configuration file lists the providers, so the method is set there.",
                ))
            } else {
                s
            };
        let port = self.port;
        s.child(div().flex().gap_2().child(
            button(t, "page", "Open status page", false, true).on_click(
                move |_: &ClickEvent, _, _| service::open_url(&format!("http://127.0.0.1:{port}/")),
            ),
        ))
    }

    /// The service runs a newer version than this window: an update replaced the app.
    fn reopen_banner(&self, t: Theme, st: &AppState, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (Some(s), Some(w)) = (api::parse_version(&st.version), api::parse_version(VERSION))
        else {
            return None;
        };
        if s <= w {
            return None;
        }
        Some(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .p_3()
                .rounded(px(10.))
                .border_1()
                .border_color(t.accent)
                .child(
                    div()
                        .text_sm()
                        .child(format!("PoliNetwork eSign was updated to {}.", st.version)),
                )
                .child(
                    button(t, "reopen", "Reopen", true, true).on_click(cx.listener(
                        |_, _: &ClickEvent, _, cx| {
                            if service::relaunch() {
                                cx.quit();
                            }
                        },
                    )),
                )
                .into_any_element(),
        )
    }
}

impl Render for Main {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Theme::of(window);
        let header = div()
            .flex()
            .items_center()
            .gap_3()
            .child(img(self.logo.clone()).size(px(40.)).rounded(px(9.)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("PoliNetwork eSign"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(t.muted)
                            .child("Sign PDFs with your CIE"),
                    ),
            );
        let mut body = div().flex().flex_col().gap_3().p_4().child(header);
        match &self.conn {
            Conn::Connecting => {
                body =
                    body.child(section(t, "Status").child(status(t, t.muted, "Connecting…", None)))
            }
            Conn::SettingUp => {
                body = body.child(section(t, "Status").child(status(
                    t,
                    t.accent,
                    "Starting PoliNetwork eSign…",
                    Some("Setting it up to start when you log in.".into()),
                )))
            }
            Conn::Failed(e) => {
                body = body.child(
                    section(t, "Status")
                        .child(status(
                            t,
                            t.bad,
                            "PoliNetwork eSign is not running",
                            Some(e.clone()),
                        ))
                        .child(div().flex().child(
                            button(t, "start", "Start", true, true).on_click(
                                cx.listener(|this, _: &ClickEvent, _, cx| this.setup(cx)),
                            ),
                        )),
                )
            }
            Conn::Running(st) => {
                let st = st.clone();
                body = body
                    .children(self.reopen_banner(t, &st, cx))
                    .child(self.reader(t, &st))
                    .child(self.method(t, &st))
                    .child(self.middleware(t, &st, cx))
                    .child(self.updates(t, &st, cx))
                    .child(self.advanced(t, &st, cx));
            }
        }
        if let Some(e) = &self.error {
            body = body.child(
                div()
                    .p_3()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t.bad)
                    .text_sm()
                    .text_color(t.bad)
                    .child(e.clone()),
            );
        }
        div()
            .id("root")
            .size_full()
            .bg(t.bg)
            .text_color(t.fg)
            .text_size(px(14.))
            .overflow_y_scroll()
            .on_action(|_: &CloseWindow, window, _| window.remove_window())
            .child(body)
    }
}
