use crate::imap::SharedVault;
use crate::keychain::has_saved_session;
use crate::service::service_status;
use crate::sync::{SharedConfig, SharedDaemonState};
use crate::tor::Socks5Client;
use std::collections::HashMap;
use std::time::Duration;
use tokio::net::TcpStream;

mod dashboard;
mod styles;
mod views;

pub use dashboard::*;
use styles::*;
pub use views::*;

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_user_address_with_domain(
    user: Option<&str>,
    server_url: &str,
    primary_domain: Option<&str>,
) -> String {
    let host = primary_domain
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| {
            !d.is_empty()
                && d != "127.0.0.1"
                && d != "::1"
                && d != "localhost"
                && !d.ends_with(".onion")
                && !d.ends_with(".i2p")
        })
        .unwrap_or_else(|| crate::ui::autoconfig::email_domain_from_server_url(server_url));
    let Some(u) = user
        .map(str::trim)
        .filter(|s| !s.is_empty() && !crate::sync::is_placeholder_monarch_username(s))
    else {
        return format!("your-username@{host}");
    };
    if u.contains('@') {
        return u.to_string();
    }
    format!("{u}@{host}")
}

fn is_monarch_mode(
    primary_domain: Option<&str>,
    auth_user: Option<&str>,
    cfg_user: Option<&str>,
) -> bool {
    if primary_domain.is_some_and(|d| d.trim().eq_ignore_ascii_case("murderkube.com")) {
        return true;
    }
    [auth_user, cfg_user].into_iter().flatten().any(|u| {
        u.trim()
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case("murderkube.com"))
    })
}

fn monarch_meta_head(is_monarch: bool) -> &'static str {
    if is_monarch {
        "<meta name=\"elektrine-monarch-mode\" content=\"true\">\n"
    } else {
        ""
    }
}

fn format_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}

fn render_copy_input(id: &str, escaped_value: &str) -> String {
    format!(
        "<div class=\"copy-group\">\
           <input id=\"{id}\" class=\"mono-copy\" type=\"text\" readonly value=\"{escaped_value}\">\
           <button type=\"button\" class=\"btn btn-secondary btn-copy\" data-copy-target=\"{id}\" aria-label=\"Copy to clipboard\">Copy</button>\
         </div>"
    )
}

pub fn render_layout(title: &str, active_nav: &str, body_content: &str) -> String {
    render_layout_with_head(title, active_nav, "", body_content)
}

pub fn render_layout_with_head(
    title: &str,
    active_nav: &str,
    extra_head: &str,
    body_content: &str,
) -> String {
    render_layout_with_theme(title, active_nav, extra_head, None, body_content)
}

fn theme_html_attrs(account_theme: Option<&crate::client::AccountTheme>) -> (String, String) {
    let Some(theme) = account_theme else {
        return (String::new(), "#0c0f14".to_string());
    };
    let clean = theme.sanitized();
    let mode = clean.mode.as_str();
    let mut attrs = format!(" data-theme-mode=\"{mode}\"");
    match mode {
        "light" => {
            attrs.push_str(" data-theme=\"light\"");
        }
        "dark" => {
            attrs.push_str(" data-theme=\"dark\"");
        }
        "custom" => {
            let scheme = clean.custom_scheme();
            attrs.push_str(&format!(" data-theme=\"{scheme}\""));
            let vals = clean.effective_custom_values();
            if !vals.is_empty() {
                let mut decls = Vec::with_capacity(vals.len() + 8);
                for (key, hex) in &vals {
                    let css_key = match key.as_str() {
                        "color_primary" => "--color-primary",
                        "color_secondary" => "--color-secondary",
                        "color_accent" => "--color-accent",
                        "color_base_100" => "--color-base-100",
                        "color_base_200" => "--color-base-200",
                        "color_base_300" => "--color-base-300",
                        "color_base_content" => "--color-base-content",
                        "color_info" => "--color-info",
                        "color_success" => "--color-success",
                        "color_warning" => "--color-warning",
                        "color_error" => "--color-error",
                        _ => continue,
                    };
                    decls.push(format!("{css_key}: {hex}"));
                    if key == "color_base_100" {
                        decls.push(format!("--base-100: {hex}"));
                    }
                    let content_var = match key.as_str() {
                        "color_primary" => Some("--color-primary-content"),
                        "color_secondary" => Some("--color-secondary-content"),
                        "color_accent" => Some("--color-accent-content"),
                        "color_info" => Some("--color-info-content"),
                        "color_success" => Some("--color-success-content"),
                        "color_warning" => Some("--color-warning-content"),
                        "color_error" => Some("--color-error-content"),
                        _ => None,
                    };
                    if let Some(cv) = content_var {
                        let fg = crate::client::AccountTheme::action_text_color(hex);
                        decls.push(format!("{cv}: {fg}"));
                    }
                }
                if !decls.is_empty() {
                    attrs.push_str(&format!(" style=\"{}\"", decls.join("; ")));
                }
            }
        }
        _ => {}
    }
    (attrs, clean.meta_theme_color())
}

pub fn render_layout_with_theme(
    title: &str,
    active_nav: &str,
    extra_head: &str,
    account_theme: Option<&crate::client::AccountTheme>,
    body_content: &str,
) -> String {
    let nav_items = [
        ("/", "Overview", "status"),
        ("/dav", "Files & DAV", "dav"),
        ("/tor", "Tor", "tor"),
        ("/kt", "Key Transparency", "kt"),
    ];

    let mut nav_html = String::new();
    for (href, label, key) in nav_items {
        let cls = if key == active_nav {
            " class=\"active\""
        } else {
            ""
        };
        nav_html.push_str(&format!("<a href=\"{href}\"{cls}>{label}</a>"));
    }

    let trimmed_title = title.trim();
    let full_title = if trimmed_title.is_empty() {
        "elektrined".to_string()
    } else if trimmed_title.starts_with("elektrined") {
        html_escape(trimmed_title)
    } else {
        format!("{} · elektrined", html_escape(trimmed_title))
    };

    let version = env!("CARGO_PKG_VERSION");
    let (html_theme_attrs, theme_color) = theme_html_attrs(account_theme);

    format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\"{html_theme_attrs}>\n\
         <head>\n\
           <meta charset=\"utf-8\">\n\
           <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
           <meta name=\"theme-color\" content=\"{theme_color}\">\n\
           <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\n\
           <script src=\"/assets/theme.js\"></script>\n\
           {extra_head}\
           <script src=\"/assets/grid.js\" defer></script>\n\
           <title>{full_title}</title>\n\
           <style>{BASE_CSS}</style>\n\
         </head>\n\
         <body>\n\
           <div id=\"cursor-glow-overlay\" aria-hidden=\"true\"></div>\n\
           <header>\n\
             <div class=\"header-inner\">\n\
               <a class=\"brand\" href=\"/\">{ELEKTRINE_LOGO_SVG}<span>elektrined</span><small>v{version}</small></a>\n\
               <div class=\"header-end\">\n\
                 <nav aria-label=\"Primary navigation\">{nav_html}</nav>\n\
                 <button type=\"button\" class=\"theme-toggle\" data-theme-toggle aria-label=\"Use light theme\" title=\"Use light theme\">{THEME_TOGGLE_SVG}</button>\n\
               </div>\n\
             </div>\n\
           </header>\n\
           <main>\n\
             {body_content}\n\
           </main>\n\
           <footer class=\"app-footer\">\n\
             <div class=\"footer-inner\">\n\
               <span>elektrined v{version}</span>\n\
               <span>Local loopback bridge</span>\n\
             </div>\n\
           </footer>\n\
         </body>\n\
         </html>\n",
    )
}

fn render_sign_in_cards(
    esc_csrf: &str,
    esc_server: &str,
    esc_user: &str,
    esc_kt_pub: &str,
    esc_kt_orig: &str,
    include_kt: bool,
    privacy_mode: bool,
) -> String {
    let remember_attr = if privacy_mode { "" } else { " checked" };
    let form_privacy_attr = if privacy_mode {
        " data-privacy-mode=\"1\""
    } else {
        ""
    };
    let browser_kt = if include_kt {
        format!(
            "<div class=\"field\">\n\
               <label for=\"browser_kt_public_key\">Key log public key (optional)</label>\n\
               <input id=\"browser_kt_public_key\" name=\"kt_public_key\" type=\"text\" value=\"{esc_kt_pub}\" placeholder=\"Optional\">\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"browser_kt_origin\">Checkpoint origin</label>\n\
               <input id=\"browser_kt_origin\" name=\"kt_origin\" type=\"text\" value=\"{esc_kt_orig}\">\n\
             </div>"
        )
    } else {
        String::new()
    };

    let pw_kt = if include_kt {
        format!(
            "<details>\n\
               <summary>Key log pinning</summary>\n\
               <div class=\"field\">\n\
                 <label for=\"kt_public_key\">Key log public key</label>\n\
                 <input id=\"kt_public_key\" name=\"kt_public_key\" type=\"text\" value=\"{esc_kt_pub}\">\n\
               </div>\n\
               <div class=\"field\">\n\
                 <label for=\"kt_origin\">Checkpoint origin</label>\n\
                 <input id=\"kt_origin\" name=\"kt_origin\" type=\"text\" value=\"{esc_kt_orig}\">\n\
               </div>\n\
             </details>"
        )
    } else {
        String::new()
    };

    format!(
        "<div class=\"section section-primary\">\n\
           <h2>Sign in</h2>\n\
           <form action=\"/login/browser/start\" method=\"POST\"{form_privacy_attr}>\n\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
             <label class=\"check\">\n\
               <input type=\"checkbox\" name=\"remember\" value=\"1\"{remember_attr}>\n\
               Remember on this computer\n\
             </label>\n\
             <button class=\"btn btn-lg\" type=\"submit\">Sign in with Browser</button>\n\
             <details>\n\
               <summary><span>Server URL &middot; <code>{esc_server}</code></span></summary>\n\
               <div class=\"field\">\n\
                 <label for=\"browser_server_url\">Server URL</label>\n\
                 <input id=\"browser_server_url\" name=\"server_url\" type=\"url\" value=\"{esc_server}\" required>\n\
               </div>\n\
               {browser_kt}\n\
             </details>\n\
           </form>\n\
           <details>\n\
             <summary>Sign in with password</summary>\n\
             <form action=\"/login\" method=\"POST\">\n\
               <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
               <div class=\"field\">\n\
                 <label for=\"username\">Username</label>\n\
                 <input id=\"username\" name=\"username\" type=\"text\" value=\"{esc_user}\" autocomplete=\"username\" placeholder=\"username or user@murderkube.com\" required>\n\
               </div>\n\
               <div class=\"field\">\n\
                 <label for=\"password\">Password</label>\n\
                 <input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>\n\
               </div>\n\
               <div class=\"field\">\n\
                 <label for=\"two_factor_code\">2FA code (optional)</label>\n\
                 <input id=\"two_factor_code\" name=\"two_factor_code\" type=\"text\" autocomplete=\"one-time-code\" placeholder=\"6-digit code\">\n\
               </div>\n\
               <div class=\"field\">\n\
                 <label for=\"server_url\">Server URL</label>\n\
                 <input id=\"server_url\" name=\"server_url\" type=\"url\" value=\"{esc_server}\" required>\n\
               </div>\n\
               <label class=\"check\">\n\
                 <input type=\"checkbox\" name=\"remember\" value=\"1\"{remember_attr}>\n\
                 Remember on this computer\n\
               </label>\n\
               <label class=\"check\">\n\
                 <input type=\"checkbox\" name=\"allow_legacy_srp_upgrade\" value=\"1\">\n\
                 Legacy account upgrade (do not enable on encrypted accounts)\n\
               </label>\n\
               {pw_kt}\n\
               <button class=\"btn btn-secondary\" type=\"submit\">Sign in</button>\n\
             </form>\n\
           </details>\n\
         </div>"
    )
}

fn render_app_setup_section(
    email_addr: &str,
    imap_host: &str,
    imap_port: u16,
    smtp_host: &str,
    smtp_port: u16,
    webdav_bind: std::net::SocketAddr,
    bridge_password: &str,
) -> String {
    let esc_email = html_escape(email_addr);
    let esc_imap_host = html_escape(imap_host);
    let esc_smtp_host = html_escape(smtp_host);
    let esc_pw = html_escape(bridge_password);
    let esc_caldav = html_escape(&format!("http://{webdav_bind}/calendars/default/"));
    let esc_carddav = html_escape(&format!("http://{webdav_bind}/contacts/default/"));

    let copy_username = render_copy_input("setup_username", &esc_email);
    let copy_bridge_pw = render_copy_input("setup_bridge_pw", &esc_pw);
    let copy_imap = render_copy_input("setup_imap", &esc_imap_host);
    let copy_smtp = render_copy_input("setup_smtp", &esc_smtp_host);
    let copy_caldav = render_copy_input("setup_caldav", &esc_caldav);
    let copy_carddav = render_copy_input("setup_carddav", &esc_carddav);

    format!(
        "<div class=\"section\">\n\
           <div class=\"card-head\">\n\
             <h2>Mail &amp; Calendar Setup</h2>\n\
             <div class=\"actions\">\n\
               <a class=\"btn btn-secondary btn-sm\" href=\"/autoconfig/apple.mobileconfig\">Apple Profile</a>\n\
               <a class=\"btn btn-secondary btn-sm\" href=\"/autoconfig/thunderbird.xml\">Thunderbird XML</a>\n\
             </div>\n\
           </div>\n\
           <div class=\"grid-2\">\n\
             <div class=\"field\">\n\
               <label for=\"setup_username\">Username</label>\n\
               {copy_username}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"setup_bridge_pw\">Bridge password</label>\n\
               {copy_bridge_pw}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"setup_imap\">IMAP &middot; port {imap_port} &middot; SSL none</label>\n\
               {copy_imap}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"setup_smtp\">SMTP &middot; port {smtp_port} &middot; SSL none</label>\n\
               {copy_smtp}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"setup_caldav\">CalDAV (Thunderbird / Calendar)</label>\n\
               {copy_caldav}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"setup_carddav\">CardDAV (Thunderbird / Contacts)</label>\n\
               {copy_carddav}\n\
             </div>\n\
           </div>\n\
         </div>"
    )
}
