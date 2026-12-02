use crate::config::Config;
use crate::http::derive_webdav_capability_token;
use crate::ui::pages::html_escape;
use blake3::Hasher;
use uuid::Uuid;

pub fn email_domain_from_server_url(server_url: &str) -> String {
    let parsed_host = reqwest::Url::parse(server_url.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    let raw_host = parsed_host.or_else(|| {
        server_url
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split(['/', ':'])
            .next()
            .map(str::to_string)
    });

    raw_host
        .map(|h| {
            h.trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase()
        })
        .filter(|h| {
            !h.is_empty()
                && h != "127.0.0.1"
                && h != "::1"
                && h != "localhost"
                && !h.ends_with(".onion")
                && !h.ends_with(".i2p")
                && h.parse::<std::net::IpAddr>()
                    .map(|ip| !ip.is_loopback())
                    .unwrap_or(true)
        })
        .unwrap_or_else(|| "elektrine.com".to_string())
}

pub fn build_apple_mobileconfig(c: &Config, username_opt: Option<&str>) -> String {
    build_apple_mobileconfig_with_domain(c, username_opt, None)
}

pub fn build_apple_mobileconfig_with_domain(
    c: &Config,
    username_opt: Option<&str>,
    primary_domain_opt: Option<&str>,
) -> String {
    let raw_user = username_opt
        .or(c.username.as_deref())
        .map(str::trim)
        .filter(|u| !u.is_empty() && !crate::sync::is_placeholder_monarch_username(u))
        .unwrap_or("elektrine");
    let email = if raw_user.contains('@') {
        raw_user.to_string()
    } else {
        let host = primary_domain_opt
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| {
                !d.is_empty()
                    && d != "127.0.0.1"
                    && d != "::1"
                    && d != "localhost"
                    && !d.ends_with(".onion")
                    && !d.ends_with(".i2p")
            })
            .unwrap_or_else(|| email_domain_from_server_url(&c.server_url));
        format!("{raw_user}@{host}")
    };

    let imap_host = c.imap_bind.ip().to_string();
    let imap_port = c.imap_bind.port();
    let smtp_host = c.smtp_bind.ip().to_string();
    let smtp_port = c.smtp_bind.port();
    let dav_host = c.webdav_bind.ip().to_string();
    let dav_port = c.webdav_bind.port();
    let bridge_pw = html_escape(&c.bridge_password);
    let dav_cap = html_escape(&derive_webdav_capability_token(&c.bridge_password));
    let principal_path = format!("/dav-{dav_cap}/principals/default/");

    let profile_uuid = deterministic_uuid_v4(&format!("profile|{email}"));
    let mail_uuid = deterministic_uuid_v4(&format!("mail|{email}"));
    let cal_uuid = deterministic_uuid_v4(&format!("caldav|{email}"));
    let card_uuid = deterministic_uuid_v4(&format!("carddav|{email}"));

    let esc_email = html_escape(&email);
    let esc_user = html_escape(raw_user);

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>EmailAccountDescription</key>
      <string>Elektrine ({esc_email})</string>
      <key>EmailAccountName</key>
      <string>{esc_user}</string>
      <key>EmailAccountType</key>
      <string>EmailTypeIMAP</string>
      <key>EmailAddress</key>
      <string>{esc_email}</string>
      <key>IncomingMailServerAuthentication</key>
      <string>EmailAuthPassword</string>
      <key>IncomingMailServerHostName</key>
      <string>{imap_host}</string>
      <key>IncomingMailServerPortNumber</key>
      <integer>{imap_port}</integer>
      <key>IncomingMailServerUseSSL</key>
      <false/>
      <key>IncomingMailServerUsername</key>
      <string>{esc_email}</string>
      <key>IncomingPassword</key>
      <string>{bridge_pw}</string>
      <key>OutgoingMailServerAuthentication</key>
      <string>EmailAuthPassword</string>
      <key>OutgoingMailServerHostName</key>
      <string>{smtp_host}</string>
      <key>OutgoingMailServerPortNumber</key>
      <integer>{smtp_port}</integer>
      <key>OutgoingMailServerUseSSL</key>
      <false/>
      <key>OutgoingMailServerUsername</key>
      <string>{esc_email}</string>
      <key>OutgoingPasswordSameAsIncomingPassword</key>
      <true/>
      <key>PayloadDescription</key>
      <string>Configures Apple Mail to use your local Elektrine bridge</string>
      <key>PayloadDisplayName</key>
      <string>Elektrine Mail ({esc_email})</string>
      <key>PayloadIdentifier</key>
      <string>com.elektrine.bridge.mail.{mail_uuid}</string>
      <key>PayloadType</key>
      <string>com.apple.mail.managed</string>
      <key>PayloadUUID</key>
      <string>{mail_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
    <dict>
      <key>CalDAVAccountDescription</key>
      <string>Elektrine Calendar ({esc_email})</string>
      <key>CalDAVHostName</key>
      <string>{dav_host}</string>
      <key>CalDAVPassword</key>
      <string>{bridge_pw}</string>
      <key>CalDAVPort</key>
      <integer>{dav_port}</integer>
      <key>CalDAVPrincipalURL</key>
      <string>{principal_path}</string>
      <key>CalDAVUseSSL</key>
      <false/>
      <key>CalDAVUsername</key>
      <string>{esc_email}</string>
      <key>PayloadDescription</key>
      <string>Configures Apple Calendar via local Elektrine CalDAV</string>
      <key>PayloadDisplayName</key>
      <string>Elektrine Calendar</string>
      <key>PayloadIdentifier</key>
      <string>com.elektrine.bridge.caldav.{cal_uuid}</string>
      <key>PayloadType</key>
      <string>com.apple.caldav.account</string>
      <key>PayloadUUID</key>
      <string>{cal_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
    <dict>
      <key>CardDAVAccountDescription</key>
      <string>Elektrine Contacts ({esc_email})</string>
      <key>CardDAVHostName</key>
      <string>{dav_host}</string>
      <key>CardDAVPassword</key>
      <string>{bridge_pw}</string>
      <key>CardDAVPort</key>
      <integer>{dav_port}</integer>
      <key>CardDAVPrincipalURL</key>
      <string>{principal_path}</string>
      <key>CardDAVUseSSL</key>
      <false/>
      <key>CardDAVUsername</key>
      <string>{esc_email}</string>
      <key>PayloadDescription</key>
      <string>Configures Apple Contacts via local Elektrine CardDAV</string>
      <key>PayloadDisplayName</key>
      <string>Elektrine Contacts</string>
      <key>PayloadIdentifier</key>
      <string>com.elektrine.bridge.carddav.{card_uuid}</string>
      <key>PayloadType</key>
      <string>com.apple.carddav.account</string>
      <key>PayloadUUID</key>
      <string>{card_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Configures Apple Mail, Calendar, and Contacts to connect to your local Elektrine bridge on 127.0.0.1.</string>
  <key>PayloadDisplayName</key>
  <string>Elektrine Local Bridge ({esc_email})</string>
  <key>PayloadIdentifier</key>
  <string>com.elektrine.bridge.profile.{profile_uuid}</string>
  <key>PayloadOrganization</key>
  <string>Elektrine</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

pub fn build_thunderbird_autoconfig_xml(c: &Config, username_opt: Option<&str>) -> String {
    build_thunderbird_autoconfig_xml_with_domain(c, username_opt, None)
}

pub fn build_thunderbird_autoconfig_xml_with_domain(
    c: &Config,
    username_opt: Option<&str>,
    primary_domain_opt: Option<&str>,
) -> String {
    let raw_user = username_opt
        .or(c.username.as_deref())
        .map(str::trim)
        .filter(|u| !u.is_empty() && !crate::sync::is_placeholder_monarch_username(u))
        .unwrap_or("elektrine");
    let esc_user = html_escape(raw_user);
    let primary_domain = primary_domain_opt
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| email_domain_from_server_url(&c.server_url));
    let mut domains: Vec<&str> = vec![primary_domain.as_str()];
    for fallback in ["elektrine.com", "murderkube.com"] {
        if !domains.iter().any(|d| d.eq_ignore_ascii_case(fallback)) {
            domains.push(fallback);
        }
    }
    let domain_tags = domains
        .iter()
        .map(|d| format!("    <domain>{}</domain>", html_escape(d)))
        .collect::<Vec<_>>()
        .join("\n");
    let esc_provider_id = html_escape(&primary_domain);
    let imap_host = c.imap_bind.ip().to_string();
    let imap_port = c.imap_bind.port();
    let smtp_host = c.smtp_bind.ip().to_string();
    let smtp_port = c.smtp_bind.port();
    let dav_host = c.webdav_bind.ip().to_string();
    let dav_port = c.webdav_bind.port();

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="{esc_provider_id}">
{domain_tags}
    <displayName>Elektrine Local Bridge</displayName>
    <displayShortName>Elektrine</displayShortName>
    <incomingServer type="imap">
      <hostname>{imap_host}</hostname>
      <port>{imap_port}</port>
      <socketType>plain</socketType>
      <authentication>password-cleartext</authentication>
      <username>{esc_user}</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>{smtp_host}</hostname>
      <port>{smtp_port}</port>
      <socketType>plain</socketType>
      <authentication>password-cleartext</authentication>
      <username>{esc_user}</username>
    </outgoingServer>
    <addressBook type="carddav">
      <username>{esc_user}</username>
      <authentication>http-basic</authentication>
      <serverURL>http://{dav_host}:{dav_port}/contacts/default/</serverURL>
    </addressBook>
    <calendar type="caldav">
      <username>{esc_user}</username>
      <authentication>http-basic</authentication>
      <serverURL>http://{dav_host}:{dav_port}/calendars/default/</serverURL>
    </calendar>
  </emailProvider>
</clientConfig>
"#
    )
}

fn deterministic_uuid_v4(seed: &str) -> String {
    let mut h = Hasher::new();
    h.update(b"elektrined-mobileconfig-uuid|");
    h.update(seed.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&h.finalize().as_bytes()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string().to_ascii_uppercase()
}
