//! Shared parts of the ESP32 programs: settings, Wi-Fi, HTTPS and memory readings.

use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::modem::Modem;
use esp_idf_svc::http::client::{Configuration as HttpConfiguration, EspHttpConnection};
use esp_idf_svc::http::Method;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sys::{self, EspError};
use esp_idf_svc::wifi::{
    AuthMethod, BlockingWifi, ClientConfiguration, Configuration as WifiConfiguration, EspWifi,
};
use std::io::{self, Read};
use std::time::Duration;

/// Contents of `settings.secret`.
pub struct Settings<'a> {
    pub wifi_name: &'a str,
    pub wifi_password: &'a str,
    /// Nym address the messages go to.
    pub recipient: &'a str,
}

impl<'a> Settings<'a> {
    /// Reads `name = value` lines. Lines starting with `#` are comments.
    /// The error is the name of the missing setting.
    pub fn parse(text: &'a str) -> Result<Self, &'static str> {
        let find = |name| {
            text.lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .filter_map(|line| line.split_once('='))
                .find(|(key, _)| key.trim() == name)
                .map(|(_, value)| value.trim())
        };
        Ok(Settings {
            wifi_name: find("wifi_name")
                .filter(|v| !v.is_empty())
                .ok_or("wifi_name")?,
            wifi_password: find("wifi_password").ok_or("wifi_password")?,
            recipient: find("recipient")
                .filter(|v| !v.is_empty())
                .ok_or("recipient")?,
        })
    }
}

pub type Wifi = BlockingWifi<EspWifi<'static>>;

/// Turns Wi-Fi on without connecting yet.
pub fn start_wifi(modem: Modem<'static>, settings: &Settings) -> Result<Wifi, EspError> {
    let events = EspSystemEventLoop::take()?;
    let nvs = EspDefaultNvsPartition::take()?;
    let mut wifi = BlockingWifi::wrap(EspWifi::new(modem, events.clone(), Some(nvs))?, events)?;
    let too_long = |_| EspError::from_infallible::<{ sys::ESP_ERR_INVALID_SIZE }>();
    wifi.set_configuration(&WifiConfiguration::Client(ClientConfiguration {
        ssid: settings.wifi_name.try_into().map_err(too_long)?,
        password: settings.wifi_password.try_into().map_err(too_long)?,
        auth_method: if settings.wifi_password.is_empty() {
            AuthMethod::None
        } else {
            AuthMethod::WPA2Personal
        },
        ..Default::default()
    }))?;
    wifi.start()?;
    Ok(wifi)
}

/// Connects if needed and waits until we have an IP address.
pub fn ensure_connected(wifi: &mut Wifi) -> Result<(), EspError> {
    if !wifi.is_connected()? {
        wifi.connect()?;
    }
    wifi.wait_netif_up()
}

/// Downloads files over HTTPS. Back-to-back requests to one server reuse the connection.
pub struct Downloader(EspHttpConnection);

impl Downloader {
    pub fn new() -> Result<Self, EspError> {
        EspHttpConnection::new(&HttpConfiguration {
            timeout: Some(Duration::from_secs(15)),
            // The server is verified against ESP-IDF's list of root certificates.
            crt_bundle_attach: Some(sys::esp_crt_bundle_attach),
            ..Default::default()
        })
        .map(Downloader)
    }

    /// Returns the response body as a reader, without collecting it in memory.
    pub fn get(&mut self, url: &str) -> io::Result<impl Read + '_> {
        let http = &mut self.0;
        http.initiate_request(Method::Get, url, &[])
            .and_then(|()| http.initiate_response())
            .map_err(io::Error::other)?;
        match http.status() {
            200 => Ok(Body(http)),
            status => Err(io::Error::other(format!("server returned {status}"))),
        }
    }
}

struct Body<'a>(&'a mut EspHttpConnection);

impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(io::Error::other)
    }
}

pub fn print_heap(when: &str) {
    // SAFETY: these ESP-IDF calls only read counters.
    let (free, lowest, largest) = unsafe {
        (
            sys::esp_get_free_heap_size(),
            sys::esp_get_minimum_free_heap_size(),
            sys::heap_caps_get_largest_free_block(sys::MALLOC_CAP_8BIT),
        )
    };
    println!("MEMORY {when}: free {free}, largest block {largest}, lowest so far {lowest} bytes");
}

/// The most the calling thread has used of its stack of `size` bytes.
pub fn print_stack(size: usize) {
    // SAFETY: NULL means "the current task".
    let unused = unsafe { sys::uxTaskGetStackHighWaterMark(std::ptr::null_mut()) } as usize;
    println!("STACK  used at most {} bytes", size - unused);
}
