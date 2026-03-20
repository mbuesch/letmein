// -*- coding: utf-8 -*-
//
// Copyright (C) 2024 - 2026 Michael Büsch <m@bues.ch>
//
// Licensed under the Apache License version 2.0
// or the MIT license, at your option.
// SPDX-License-Identifier: Apache-2.0 OR MIT

use anyhow::{self as ah, Context as _, format_err as err};
use letmein_conf::{Config, ConfigVariant, Ini, Resource};
use letmein_proto::PORT;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

const CONFIG_FILE: &str = "letmein.conf";
const SERVERS_CONF_FILE: &str = "servers.conf";

fn set_config_file_permissions(path: &Path) -> ah::Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| err!("Failed to set permissions on {}", path.display()))?;

    #[cfg(not(unix))]
    let _ = path;

    Ok(())
}

pub fn write_config_file(ini: &mut Ini, path: &Path) -> ah::Result<()> {
    ini.write_file(path)?;
    // Setting permissions after writing the file is racy,
    // but we don't care too much about it.
    set_config_file_permissions(path)
}

pub fn gui_config_dir() -> ah::Result<PathBuf> {
    #[cfg(target_os = "android")]
    {
        let dir = PathBuf::from("/data/data/ch.bues.letmein/files");
        fs::create_dir_all(&dir).context("Failed to create config directory")?;
        Ok(dir)
    }

    #[cfg(not(target_os = "android"))]
    {
        let mut dir = if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
            PathBuf::from(dir)
        } else if let Ok(home) = std::env::var("HOME") {
            PathBuf::from(home).join(".config")
        } else {
            PathBuf::from(".")
        };
        dir = dir.join("letmein-gui");
        fs::create_dir_all(&dir).context("Failed to create config directory")?;
        Ok(dir)
    }
}

pub fn config_file_path() -> ah::Result<PathBuf> {
    Ok(gui_config_dir()?.join(CONFIG_FILE))
}

pub fn load_config() -> ah::Result<Config> {
    let path = config_file_path().context("Failed to get config file path")?;
    let mut config = Config::new(ConfigVariant::Client);
    if path.exists() {
        set_config_file_permissions(&path)?;
        config
            .load(&path)
            .with_context(|| err!("Failed to load configuration: {}", path.display()))?;
    }
    Ok(config)
}

#[derive(Clone, PartialEq)]
pub struct ServerEntry {
    pub name: String,
    pub addr: String,
    pub user_id: String,
    pub control_port: String,
    pub control_protocol: ControlProtocol,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ControlProtocol {
    #[default]
    Tcp,
    Udp,
}

impl ControlProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub fn parse(value: &str) -> ah::Result<Self> {
        match value.trim() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(err!(
                "Invalid control protocol '{value}' (expected 'tcp' or 'udp')"
            )),
        }
    }
}

impl Default for ServerEntry {
    fn default() -> Self {
        Self {
            name: String::new(),
            addr: String::new(),
            user_id: String::new(),
            control_port: PORT.to_string(),
            control_protocol: Default::default(),
        }
    }
}

pub fn load_server_list() -> ah::Result<Vec<ServerEntry>> {
    let path = gui_config_dir()
        .context("Failed to get GUI config directory")?
        .join(SERVERS_CONF_FILE);
    let ini = Ini::new_from_file(&path)
        .with_context(|| err!("Failed to read server list file: {}", path.display()))?;
    let Some(ini) = ini else {
        return Ok(vec![]);
    };
    set_config_file_permissions(&path)?;
    server_list_from_ini(&ini)
        .with_context(|| err!("Failed to parse server list file: {}", path.display()))
}

fn server_list_from_ini(ini: &Ini) -> ah::Result<Vec<ServerEntry>> {
    let mut entries = Vec::with_capacity(32);
    let mut i: usize = 0;
    loop {
        let section = format!("server-{i}");
        if ini.options_iter(&section).is_none() {
            break;
        }
        let name = ini
            .get(&section, "name")
            .context("Failed to get server list 'name'")?
            .trim()
            .to_string();
        let addr = ini
            .get(&section, "addr")
            .context("Failed to get server list 'addr'")?
            .trim()
            .to_string();
        let user_id = ini
            .get(&section, "user")
            .context("Failed to get server list 'user'")?
            .trim()
            .to_string();
        let control_port = ini
            .get(&section, "control-port")
            .map_or_else(|| PORT.to_string(), |s| s.trim().to_string());
        let control_protocol = ini
            .get(&section, "control-protocol")
            .map(ControlProtocol::parse)
            .transpose()
            .with_context(|| format!("Invalid control protocol in [{section}]"))?
            .unwrap_or_default();
        entries.push(ServerEntry {
            name,
            addr,
            user_id,
            control_port,
            control_protocol,
        });
        i += 1;
    }
    Ok(entries)
}

pub fn save_server_list(entries: &[ServerEntry]) -> ah::Result<()> {
    let path = gui_config_dir()?.join(SERVERS_CONF_FILE);
    write_config_file(&mut server_list_to_ini(entries), &path).context("Failed to save server list")
}

fn server_list_to_ini(entries: &[ServerEntry]) -> Ini {
    let mut ini = Ini::new();
    for (i, entry) in entries.iter().enumerate() {
        let section = format!("server-{i}");
        ini.set(&section, "name", &entry.name);
        ini.set(&section, "addr", &entry.addr);
        ini.set(&section, "user", &entry.user_id);
        ini.set(&section, "control-port", &entry.control_port);
        ini.set(
            &section,
            "control-protocol",
            entry.control_protocol.as_str(),
        );
    }
    ini
}

pub fn resource_display_name(res: &Resource) -> (String, String) {
    match res {
        Resource::Port {
            id, port, tcp, udp, ..
        } => {
            let proto = match (tcp, udp) {
                (true, true) => "TCP/UDP",
                (true, false) => "TCP",
                (false, true) => "UDP",
                _ => "",
            };
            (
                format!("Port {port}"),
                format!("{proto}  \u{2022}  ID {id}"),
            )
        }
        Resource::Jump { id, .. } => ("Jump rule".into(), format!("ID {id}")),
    }
}

// vim: ts=4 sw=4 expandtab
