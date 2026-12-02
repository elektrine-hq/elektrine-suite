use std::time::{SystemTime, UNIX_EPOCH};

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

pub fn utc_http_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_http_date(secs)
}

pub fn format_unix_http_date(secs: u64) -> String {
    let (year, m, d, hour, min, sec, wday) = unix_secs_to_utc_parts(secs as i64);
    format!(
        "{wday}, {d:02} {} {year:04} {hour:02}:{min:02}:{sec:02} GMT",
        MONTHS[(m - 1) as usize]
    )
}

pub fn format_imap_internaldate(raw: &str) -> String {
    let Some(secs) = parse_timestamp_utc_secs(raw) else {
        return "01-Jan-1970 00:00:00 +0000".to_string();
    };
    let (year, m, d, hour, min, sec, _wday) = unix_secs_to_utc_parts(secs);
    if !(1..=9999).contains(&year) {
        return "01-Jan-1970 00:00:00 +0000".to_string();
    }
    format!(
        "{d:02}-{} {hour:02}:{min:02}:{sec:02} +0000",
        format_args!("{}-{year:04}", MONTHS[(m - 1) as usize])
    )
}

pub fn format_rfc2822_date(raw: &str) -> String {
    let Some(secs) = parse_timestamp_utc_secs(raw) else {
        return "Thu, 01 Jan 1970 00:00:00 +0000".to_string();
    };
    let (year, m, d, hour, min, sec, wday) = unix_secs_to_utc_parts(secs);
    if !(1..=9999).contains(&year) {
        return "Thu, 01 Jan 1970 00:00:00 +0000".to_string();
    }
    format!(
        "{wday}, {d:02} {} {year:04} {hour:02}:{min:02}:{sec:02} +0000",
        MONTHS[(m - 1) as usize]
    )
}

pub fn civil_to_iso8601_utc(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
    tz_offset_secs: i64,
) -> Option<String> {
    let secs = ymd_hms_to_unix_secs(year, month, day, hour, min, sec, tz_offset_secs)?;
    let (y, m, d, hh, mm, ss, _) = unix_secs_to_utc_parts(secs);
    if !(1..=9999).contains(&y) {
        return None;
    }
    Some(format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"))
}

pub fn parse_tz_offset_str_secs(raw_tz: &str) -> Option<i64> {
    let tz = raw_tz.trim();
    if tz.len() == 7 && tz.is_ascii() && (tz.starts_with('+') || tz.starts_with('-')) {
        let sign = if tz.starts_with('-') { -1i64 } else { 1i64 };
        let hh = tz[1..3].parse::<i64>().ok()?;
        let mm = tz[3..5].parse::<i64>().ok()?;
        let ss = tz[5..7].parse::<i64>().ok()?;
        if hh <= 23 && mm <= 59 && ss <= 59 {
            return Some(sign * (hh * 3600 + mm * 60 + ss));
        }
    }
    parse_tz_offset_secs(tz)
}

fn unix_secs_to_utc_parts(secs: i64) -> (i64, u32, u32, u32, u32, u32, &'static str) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u64;
    let hour = (rem / 3_600) as u32;
    let min = ((rem % 3_600) / 60) as u32;
    let sec = (rem % 60) as u32;
    let wday = WEEKDAYS[days.rem_euclid(7) as usize];

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if m <= 2 { y + 1 } else { y };

    (year, m, d, hour, min, sec, wday)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn ymd_hms_to_unix_secs(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
    tz_offset_secs: i64,
) -> Option<i64> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let clamped_sec = sec.min(59);

    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_u64 = month as u64;
    let d_u64 = day as u64;
    let doy = (153 * (if m_u64 > 2 { m_u64 - 3 } else { m_u64 + 9 }) + 2) / 5 + d_u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;

    let local_secs = days
        .checked_mul(86_400)?
        .checked_add((hour as i64) * 3_600 + (min as i64) * 60 + (clamped_sec as i64))?;
    local_secs.checked_sub(tz_offset_secs)
}

fn parse_month_abbrev(s: &str) -> Option<u32> {
    for (idx, m) in MONTHS.iter().enumerate() {
        if s.eq_ignore_ascii_case(m) {
            return Some((idx as u32) + 1);
        }
    }
    None
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let min: u32 = parts.next()?.parse().ok()?;
    let sec: u32 = match parts.next() {
        Some(sec_raw) => {
            let integer_part = sec_raw.split('.').next().unwrap_or(sec_raw);
            integer_part.parse().ok()?
        }
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((hour, min, sec))
}

fn parse_tz_offset_secs(raw_tz: &str) -> Option<i64> {
    let tz = raw_tz.trim();
    if tz.is_empty()
        || tz.eq_ignore_ascii_case("Z")
        || tz.eq_ignore_ascii_case("GMT")
        || tz.eq_ignore_ascii_case("UTC")
        || tz.eq_ignore_ascii_case("UT")
    {
        return Some(0);
    }
    let tz = tz.split_whitespace().next().unwrap_or(tz);
    if tz.eq_ignore_ascii_case("GMT")
        || tz.eq_ignore_ascii_case("UTC")
        || tz.eq_ignore_ascii_case("UT")
    {
        return Some(0);
    }
    let (sign, rest) = if let Some(r) = tz.strip_prefix('+') {
        (1i64, r)
    } else if let Some(r) = tz.strip_prefix('-') {
        (-1i64, r)
    } else {
        return match tz.to_ascii_uppercase().as_str() {
            "EST" => Some(-5 * 3600),
            "EDT" => Some(-4 * 3600),
            "CST" => Some(-6 * 3600),
            "CDT" => Some(-5 * 3600),
            "MST" => Some(-7 * 3600),
            "MDT" => Some(-6 * 3600),
            "PST" => Some(-8 * 3600),
            "PDT" => Some(-7 * 3600),
            _ => None,
        };
    };

    let (hh, mm) = if let Some((h_s, m_s)) = rest.split_once(':') {
        (h_s.parse::<i64>().ok()?, m_s.parse::<i64>().ok()?)
    } else if rest.len() == 4 && rest.is_ascii() {
        (
            rest[0..2].parse::<i64>().ok()?,
            rest[2..4].parse::<i64>().ok()?,
        )
    } else if rest.len() == 2 && rest.is_ascii() {
        (rest.parse::<i64>().ok()?, 0)
    } else {
        return None;
    };

    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) {
        return None;
    }
    Some(sign * (hh * 3_600 + mm * 60))
}

pub fn parse_timestamp_utc_secs(raw: &str) -> Option<i64> {
    if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }

    parse_iso8601_utc_secs(trimmed)
        .or_else(|| parse_imap_date_utc_secs(trimmed))
        .or_else(|| parse_rfc2822_utc_secs(trimmed))
}

fn parse_iso8601_utc_secs(s: &str) -> Option<i64> {
    if s.len() < 10 {
        return None;
    }
    let b = s.as_bytes();
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;

    if s.len() == 10 {
        return ymd_hms_to_unix_secs(year, month, day, 0, 0, 0, 0);
    }

    let sep = b[10];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let time_and_tz = s.get(11..)?.trim();
    if time_and_tz.is_empty() {
        return None;
    }

    let (time_part, tz_part) = if let Some(stripped) = time_and_tz
        .strip_suffix('Z')
        .or_else(|| time_and_tz.strip_suffix('z'))
    {
        (stripped.trim(), "Z")
    } else if let Some(idx) = time_and_tz.rfind(['+', '-']) {
        if idx >= 4 {
            (&time_and_tz[..idx], &time_and_tz[idx..])
        } else {
            return None;
        }
    } else {
        (time_and_tz, "Z")
    };

    let (hour, min, sec) = parse_hms(time_part.trim())?;
    let tz_offset = parse_tz_offset_secs(tz_part)?;
    ymd_hms_to_unix_secs(year, month, day, hour, min, sec, tz_offset)
}

fn parse_imap_date_utc_secs(s: &str) -> Option<i64> {
    let s = s.trim_start();
    let (date_tok, rest) = s.split_once(char::is_whitespace)?;
    let mut dparts = date_tok.split('-');
    let day: u32 = dparts.next()?.parse().ok()?;
    let mon = parse_month_abbrev(dparts.next()?)?;
    let year: i64 = dparts.next()?.parse().ok()?;
    if dparts.next().is_some() {
        return None;
    }

    let rest = rest.trim_start();
    let (time_tok, tz_tok) = match rest.split_once(char::is_whitespace) {
        Some((t, z)) => (t, z),
        None => (rest, "+0000"),
    };
    let (hour, min, sec) = parse_hms(time_tok)?;
    let tz_offset = parse_tz_offset_secs(tz_tok)?;
    ymd_hms_to_unix_secs(year, mon, day, hour, min, sec, tz_offset)
}

fn parse_rfc2822_utc_secs(s: &str) -> Option<i64> {
    let after_wday = if let Some((_wday, rest)) = s.split_once(',') {
        rest.trim_start()
    } else {
        s
    };

    let mut iter = after_wday.split_whitespace();
    let day: u32 = iter.next()?.parse().ok()?;
    let mon = parse_month_abbrev(iter.next()?)?;
    let year_raw: i64 = iter.next()?.parse().ok()?;
    let year = if (0..50).contains(&year_raw) {
        2000 + year_raw
    } else if (50..100).contains(&year_raw) {
        1900 + year_raw
    } else {
        year_raw
    };
    let time_tok = iter.next()?;
    let (hour, min, sec) = parse_hms(time_tok)?;
    let tz_rest: String = iter.collect::<Vec<_>>().join(" ");
    let tz_offset = if tz_rest.is_empty() {
        0
    } else {
        parse_tz_offset_secs(&tz_rest)?
    };

    ymd_hms_to_unix_secs(year, mon, day, hour, min, sec, tz_offset)
}
