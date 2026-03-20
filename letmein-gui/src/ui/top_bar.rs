// -*- coding: utf-8 -*-
//
// Copyright (C) 2024 - 2026 Michael Büsch <m@bues.ch>
//
// Licensed under the Apache License version 2.0
// or the MIT license, at your option.
// SPDX-License-Identifier: Apache-2.0 OR MIT

use base64::prelude::*;
use dioxus::prelude::*;
use std::sync::LazyLock;

const LOGO_SVG: &[u8] = include_bytes!("../../../assets/letmein-logo.svg");
static LOGO_DATA_URL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "data:image/svg+xml;base64,{}",
        BASE64_STANDARD.encode(LOGO_SVG)
    )
});

#[component]
fn BackButton(onclick: EventHandler<MouseEvent>) -> Element {
    rsx! {
        button { class: "topbar-back-btn", aria_label: "Back", onclick,
            svg {
                class: "topbar-back-icon",
                view_box: "0 0 40 40",
                "aria-hidden": "true",
                path { d: "M 35 20 H 5 M 16 9 L 5 20 L 16 31" }
            }
        }
    }
}

#[component]
pub(super) fn DiscardButton(onclick: EventHandler<MouseEvent>) -> Element {
    rsx! {
        button {
            class: "topbar-discard-btn",
            title: "Discard changes",
            aria_label: "Discard changes",
            onclick,
            svg {
                class: "topbar-discard-icon",
                view_box: "0 0 26 26",
                "aria-hidden": "true",
                path { d: "M 6 6 L 20 20 M 20 6 L 6 20" }
            }
        }
    }
}

#[component]
pub(super) fn TopBar(
    back_action: Option<EventHandler<MouseEvent>>,
    title: String,
    status: Option<(bool, String)>,
    show_logo: bool,
    children: Option<Element>,
) -> Element {
    rsx! {
        div { class: "topbar",
            if let Some(handler) = back_action {
                BackButton { onclick: handler }
            } else {
                div { style: "width: 40px;" }
            }

            div { class: "topbar-title",
                if show_logo {
                    img {
                        class: "topbar-logo-img",
                        src: LOGO_DATA_URL.as_str(),
                        alt: "letmein logo",
                    }
                }
                h1 { "{title}" }
            }

            div { class: "topbar-status",
                if let Some((is_ok, msg)) = status {
                    if is_ok {
                        span { class: "topbar-status-ok", "{msg}" }
                    } else {
                        div { class: "topbar-status-error",
                            div { class: "topbar-status-error-prefix", "Error:" }
                            div { "{msg}" }
                        }
                    }
                }
            }

            if let Some(ch) = children {
                {ch}
            } else {
                div { style: "width: 40px;" }
            }
        }
    }
}

// vim: ts=4 sw=4 expandtab
