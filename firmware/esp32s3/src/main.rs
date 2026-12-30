//! Relais Anonymous sur ESP32-S3 : seul le matériel est géré ici.
//!
//! Avec `WIFI_SSID` / `WIFI_PASSWORD` à la compilation, la carte rejoint votre
//! réseau. Sinon elle crée le sien, avec un mot de passe aléatoire affiché sur
//! le port série et conservé en mémoire flash.

use std::net::TcpListener;

use anonymous_mcu::{random_token, server, Options, STACK_SIZE};
use anyhow::{Context, Result};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::hal::task::thread::{MallocCap, ThreadSpawnConfiguration};
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{
    AccessPointConfiguration, AuthMethod, BlockingWifi, ClientConfiguration, Configuration, EspWifi,
};

const PORT: u16 = 8000;

/// Secret aléatoire, créé au premier démarrage puis relu en flash.
fn stored_secret(nvs: &mut EspNvs<NvsDefault>, key: &str) -> Result<String> {
    let mut buffer = [0u8; 64];
    if let Some(value) = nvs.get_str(key, &mut buffer)? {
        return Ok(value.to_owned());
    }
    let value = random_token()[..20].to_owned();
    nvs.set_str(key, &value)?;
    Ok(value)
}

fn free_memory() -> u32 {
    // SAFETY : simple lecture d'un compteur d'ESP-IDF.
    unsafe { sys::esp_get_free_heap_size() }
}

fn main() -> Result<()> {
    sys::link_patches();

    let peripherals = Peripherals::take()?;
    let events = EspSystemEventLoop::take()?;
    let partition = EspDefaultNvsPartition::take()?;
    let mut nvs = EspNvs::new(partition.clone(), "anonymous", true)?;

    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(peripherals.modem, events.clone(), Some(partition))?,
        events,
    )?;

    // Le Wi-Fi doit être actif avant tout tirage aléatoire (source matérielle).
    let station = option_env!("WIFI_SSID");
    wifi.set_configuration(&Configuration::Client(ClientConfiguration::default()))?;
    wifi.start()?;
    let debug_token = stored_secret(&mut nvs, "debug")?;

    let ip = if let Some(ssid) = station {
        wifi.set_configuration(&Configuration::Client(ClientConfiguration {
            ssid: ssid.try_into().ok().context("WIFI_SSID trop long")?,
            password: option_env!("WIFI_PASSWORD")
                .unwrap_or("")
                .try_into()
                .ok()
                .context("WIFI_PASSWORD trop long")?,
            ..Default::default()
        }))?;
        wifi.connect()?;
        wifi.wait_netif_up()?;
        wifi.wifi().sta_netif().get_ip_info()?.ip
    } else {
        let password = stored_secret(&mut nvs, "ap")?;
        wifi.stop()?;
        wifi.set_configuration(&Configuration::AccessPoint(AccessPointConfiguration {
            ssid: "Anonymous-ESP32".try_into().ok().context("nom de réseau")?,
            password: password.as_str().try_into().ok().context("mot de passe")?,
            auth_method: AuthMethod::WPA2Personal,
            max_connections: 4,
            ..Default::default()
        }))?;
        wifi.start()?;
        wifi.wait_netif_up()?;
        println!("Réseau Wi-Fi : Anonymous-ESP32 — mot de passe : {password}");
        wifi.wifi().ap_netif().get_ip_info()?.ip
    };

    println!("Adresse : http://{ip}:{PORT}");
    println!("Diagnostic — jeton : {debug_token}");

    // SAFETY : simple lecture de la cause du redémarrage.
    let reason = unsafe { sys::esp_reset_reason() };
    let options = Options {
        password: option_env!("ANONYMOUS_PASSWORD").map(str::to_owned),
        debug_token: Some(debug_token),
        max_messages: 64,
        boot_note: Some(format!("démarrage, cause du redémarrage : {reason}")),
        free_memory: Some(free_memory),
    };
    // La pile du serveur est trop grande pour la RAM interne : PSRAM.
    // Ce fil ne doit jamais écrire en flash (NVS).
    ThreadSpawnConfiguration {
        stack_size: STACK_SIZE,
        stack_alloc_caps: MallocCap::Spiram | MallocCap::Cap8bit,
        ..Default::default()
    }
    .set()?;
    let listener = TcpListener::bind(("0.0.0.0", PORT))?;
    std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(move || server::run(listener, options))?
        .join()
        .ok()
        .context("le serveur s'est arrêté brutalement")??;
    Ok(())
}
