//! PoliNetwork eSign's window: shows the card reader, the signing method, the CIE middleware and updates, and
//! changes the settings, through the signing service's loopback API. The service (the Go `esign` executable next to
//! this one) does the signing and runs without the window.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod api;
mod service;
mod view;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui::{
    App, Application, Bounds, KeyBinding, Menu, MenuItem, TitlebarOptions, WindowBounds,
    WindowOptions, actions, prelude::*, px, size,
};

actions!(esign, [Quit, CloseWindow]);

/// The release this window belongs to, set by the build scripts; "dev" otherwise.
pub const VERSION: &str = match option_env!("ESIGN_VERSION") {
    Some(v) => v,
    None => "dev",
};

fn main() {
    let urls: Arc<Mutex<Vec<String>>> = Arc::default();
    let app = Application::new();
    {
        let urls = urls.clone();
        // macOS opens the app for polinetwork-esign:// links, which only ask for the service to run.
        app.on_open_urls(move |u| urls.lock().unwrap().extend(u));
    }
    app.on_reopen(|cx| {
        if let Some(w) = cx.windows().first() {
            let _ = w.update(cx, |_, window, _| window.activate_window());
        } else {
            open_window(cx);
        }
    });
    app.run(move |cx: &mut App| {
        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.bind_keys([
            KeyBinding::new("cmd-q", Quit, None),
            KeyBinding::new("cmd-w", CloseWindow, None),
            KeyBinding::new("ctrl-q", Quit, None),
            KeyBinding::new("ctrl-w", CloseWindow, None),
        ]);
        cx.set_menus(vec![Menu {
            name: "PoliNetwork eSign".into(),
            items: vec![MenuItem::action("Quit PoliNetwork eSign", Quit)],
        }]);
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        if !cfg!(target_os = "macos") {
            open_window(cx);
            return;
        }
        // A link arrives right after launch: give it a moment, then start the service without a window.
        cx.spawn(async move |cx| {
            cx.background_executor()
                .timer(Duration::from_millis(400))
                .await;
            let pending: Vec<String> = std::mem::take(&mut *urls.lock().unwrap());
            if let Some(url) = pending.into_iter().next() {
                let _ = cx
                    .background_executor()
                    .spawn(async move { service::run(&["open-url", &url]) })
                    .await;
                let _ = cx.update(|cx| cx.quit());
                return;
            }
            let _ = cx.update(open_window);
        })
        .detach();
    });
}

fn open_window(cx: &mut App) {
    let bounds = Bounds::centered(None, size(px(440.), px(680.)), cx);
    let opened = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("PoliNetwork eSign".into()),
                ..Default::default()
            }),
            window_min_size: Some(size(px(360.), px(420.))),
            app_id: Some("org.polinetwork.esign".into()),
            ..Default::default()
        },
        |window, cx| cx.new(|cx| view::Main::new(window, cx)),
    );
    if opened.is_ok() {
        cx.activate(true);
    }
}
