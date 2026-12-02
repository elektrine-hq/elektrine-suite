use super::*;

impl ElektrineApiClient {
    pub async fn get_caldav_event(
        &self,
        token: &str,
        user: &str,
        calendar_id: &str,
        event_uid: &str,
    ) -> Result<String, String> {
        let url = format!(
            "{}/calendars/{}/{}/{}",
            self.base_url,
            encode_path_segment(user),
            encode_path_segment(calendar_id),
            encode_path_segment(event_uid)
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("caldav_get_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("caldav_get_http_{}", resp.status()));
        }

        read_bounded_text(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("caldav_read_error: {e}"))
    }

    pub async fn put_caldav_event(
        &self,
        token: &str,
        user: &str,
        calendar_id: &str,
        event_uid: &str,
        ical_body: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/calendars/{}/{}/{}",
            self.base_url,
            encode_path_segment(user),
            encode_path_segment(calendar_id),
            encode_path_segment(event_uid)
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .header("Content-Type", "text/calendar; charset=utf-8")
            .body(ical_body.to_string())
            .send()
            .await
            .map_err(|e| format!("caldav_put_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("caldav_put_http_{}", resp.status()));
        }

        Ok(())
    }

    pub async fn get_carddav_contact(
        &self,
        token: &str,
        user: &str,
        contact_uid: &str,
    ) -> Result<String, String> {
        let url = format!(
            "{}/addressbooks/{}/contacts/{}",
            self.base_url,
            encode_path_segment(user),
            encode_path_segment(contact_uid)
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("carddav_get_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("carddav_get_http_{}", resp.status()));
        }

        read_bounded_text(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("carddav_read_error: {e}"))
    }

    pub async fn put_carddav_contact(
        &self,
        token: &str,
        user: &str,
        contact_uid: &str,
        vcard_body: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/addressbooks/{}/contacts/{}",
            self.base_url,
            encode_path_segment(user),
            encode_path_segment(contact_uid)
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .header("Content-Type", "text/vcard; charset=utf-8")
            .body(vcard_body.to_string())
            .send()
            .await
            .map_err(|e| format!("carddav_put_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("carddav_put_http_{}", resp.status()));
        }

        Ok(())
    }

    pub async fn get_soma_file(
        &self,
        token: &str,
        user: &str,
        path: &str,
    ) -> Result<Vec<u8>, String> {
        let clean_path = encode_dav_subpath(path);
        let url = format!(
            "{}/soma-dav/{}/{}",
            self.base_url,
            encode_path_segment(user),
            clean_path
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("soma_get_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("soma_get_http_{}", resp.status()));
        }

        read_bounded_bytes(resp, MAX_API_BINARY_BODY_BYTES)
            .await
            .map_err(|e| format!("soma_read_error: {e}"))
    }

    pub async fn put_soma_file(
        &self,
        token: &str,
        user: &str,
        path: &str,
        data: &[u8],
    ) -> Result<(), String> {
        let clean_path = encode_dav_subpath(path);
        let url = format!(
            "{}/soma-dav/{}/{}",
            self.base_url,
            encode_path_segment(user),
            clean_path
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .header("Content-Type", "application/octet-stream")
            .body(data.to_vec())
            .send()
            .await
            .map_err(|e| format!("soma_put_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("soma_put_http_{}", resp.status()));
        }

        Ok(())
    }

    pub async fn delete_caldav_event(
        &self,
        token: &str,
        user: &str,
        calendar_id: &str,
        event_uid: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/calendars/{}/{}/{}",
            self.base_url,
            encode_path_segment(user),
            encode_path_segment(calendar_id),
            encode_path_segment(event_uid)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("caldav_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("caldav_delete_http_{}", resp.status()))
    }

    pub async fn delete_carddav_contact(
        &self,
        token: &str,
        user: &str,
        contact_uid: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/addressbooks/{}/contacts/{}",
            self.base_url,
            encode_path_segment(user),
            encode_path_segment(contact_uid)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("carddav_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("carddav_delete_http_{}", resp.status()))
    }

    pub async fn delete_soma_file(
        &self,
        token: &str,
        user: &str,
        path: &str,
    ) -> Result<(), String> {
        let clean_path = encode_dav_subpath(path);
        let url = format!(
            "{}/soma-dav/{}/{}",
            self.base_url,
            encode_path_segment(user),
            clean_path
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("soma_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("soma_delete_http_{}", resp.status()))
    }

    pub async fn upload_zk_soma_file(
        &self,
        token: &str,
        folder: &str,
        transport_filename: &str,
        sealed_container: &[u8],
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/soma/upload", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(&serde_json::json!({
                "folder": folder,
                "filename": transport_filename,
                "content_type": "application/octet-stream",
                "data": BASE64_STANDARD.encode(sealed_container),
            }))
            .send()
            .await
            .map_err(|e| format!("zk_soma_upload_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("zk_soma_upload_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_zk_soma_upload_json: {e}"))
    }

    pub async fn init_soma_upload(
        &self,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/soma/uploads", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("soma_chunk_init_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("soma_chunk_init_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_soma_chunk_init_json: {e}"))
    }

    pub async fn put_soma_upload_chunk(
        &self,
        token: &str,
        session_id: &str,
        index: usize,
        chunk_bytes: &[u8],
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/soma/uploads/{}/chunks/{}",
            self.base_url,
            encode_path_segment(session_id),
            index
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .header("Content-Type", "application/octet-stream")
            .body(chunk_bytes.to_vec())
            .send()
            .await
            .map_err(|e| format!("soma_chunk_put_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("soma_chunk_put_http_{}", resp.status()));
        }

        Ok(())
    }

    pub async fn complete_soma_upload(
        &self,
        token: &str,
        session_id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/soma/uploads/{}/complete",
            self.base_url,
            encode_path_segment(session_id)
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("soma_chunk_complete_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("soma_chunk_complete_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_soma_chunk_complete_json: {e}"))
    }

    pub async fn abort_soma_upload(&self, token: &str, session_id: &str) -> Result<(), String> {
        let url = format!(
            "{}/api/soma/uploads/{}",
            self.base_url,
            encode_path_segment(session_id)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("soma_chunk_abort_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("soma_chunk_abort_http_{}", resp.status()))
    }

    pub async fn create_soma_folder(
        &self,
        token: &str,
        path: &str,
        encrypted_meta: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/soma/folders", self.base_url);
        let mut payload = serde_json::json!({
            "path": path,
        });
        if let Some(meta) = encrypted_meta {
            payload["encrypted_meta"] = meta.clone();
        }
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("soma_folder_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("soma_folder_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_soma_folder_json: {e}"))
    }

    pub async fn delete_soma_file_by_id(&self, token: &str, id: &str) -> Result<(), String> {
        let url = format!("{}/api/soma/{}", self.base_url, encode_path_segment(id));
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("zk_soma_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("zk_soma_delete_http_{}", resp.status()))
    }

    pub async fn delete_soma_folder(&self, token: &str, path: &str) -> Result<(), String> {
        let url = format!("{}/api/soma/folders", self.base_url);
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "path": path }))
            .send()
            .await
            .map_err(|e| format!("soma_folder_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("soma_folder_delete_http_{}", resp.status()))
    }

    pub async fn list_api_calendars(&self, token: &str) -> Result<Vec<serde_json::Value>, String> {
        let url = format!("{}/api/calendars", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("calendar_api_list_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("calendar_api_list_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_calendar_api_list_json: {e}"))?;

        let arr = json
            .pointer("/data/calendars")
            .or_else(|| json.get("calendars"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr)
    }

    pub async fn create_api_calendar(
        &self,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/calendars", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("calendar_api_create_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("calendar_api_create_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_calendar_api_create_json: {e}"))?;

        Ok(json
            .pointer("/data/calendar")
            .or_else(|| json.get("calendar"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn list_api_calendar_events(
        &self,
        token: &str,
        calendar_id: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        const PAGE_LIMIT: usize = 500;
        const MAX_EVENTS: usize = 5000;

        let mut all_events = Vec::new();
        let mut offset = 0usize;

        while all_events.len() < MAX_EVENTS {
            let url = format!(
                "{}/api/calendars/{}/events",
                self.base_url,
                encode_path_segment(calendar_id)
            );
            let resp = self
                .http
                .get(&url)
                .bearer_auth(token)
                .query(&[("limit", PAGE_LIMIT), ("offset", offset)])
                .send()
                .await
                .map_err(|e| format!("calendar_api_events_network_error: {e}"))?;

            if !resp.status().is_success() {
                return Err(format!("calendar_api_events_http_{}", resp.status()));
            }

            let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
                .await
                .map_err(|e| format!("invalid_calendar_api_events_json: {e}"))?;

            let batch = json
                .pointer("/data/events")
                .or_else(|| json.get("events"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            let count = batch.len();
            all_events.extend(batch);
            if count < PAGE_LIMIT {
                break;
            }
            offset += count;
        }

        Ok(all_events)
    }

    pub async fn create_api_calendar_event(
        &self,
        token: &str,
        calendar_id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/calendars/{}/events",
            self.base_url,
            encode_path_segment(calendar_id)
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("calendar_api_event_create_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("calendar_api_event_create_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_calendar_api_event_create_json: {e}"))?;

        Ok(json
            .pointer("/data/event")
            .or_else(|| json.get("event"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn update_api_calendar_event(
        &self,
        token: &str,
        event_id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/events/{}",
            self.base_url,
            encode_path_segment(event_id)
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("calendar_api_event_update_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("calendar_api_event_update_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_calendar_api_event_update_json: {e}"))?;

        Ok(json
            .pointer("/data/event")
            .or_else(|| json.get("event"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn delete_api_calendar_event(
        &self,
        token: &str,
        event_id: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/events/{}",
            self.base_url,
            encode_path_segment(event_id)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("calendar_api_event_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("calendar_api_event_delete_http_{}", resp.status()))
    }

    pub async fn list_api_contacts(&self, token: &str) -> Result<Vec<serde_json::Value>, String> {
        const PAGE_LIMIT: usize = 100;
        const MAX_CONTACTS: usize = 5000;

        let mut all_contacts = Vec::new();
        let mut offset = 0usize;

        while all_contacts.len() < MAX_CONTACTS {
            let url = format!("{}/api/contacts", self.base_url);
            let resp = self
                .http
                .get(&url)
                .bearer_auth(token)
                .query(&[("limit", PAGE_LIMIT), ("offset", offset)])
                .send()
                .await
                .map_err(|e| format!("contacts_api_list_network_error: {e}"))?;

            if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                let retry_secs = parse_retry_after_header(resp.headers(), 60);
                return Err(format!("rate_limited:{retry_secs}"));
            }

            if !resp.status().is_success() {
                return Err(format!("contacts_api_list_http_{}", resp.status()));
            }

            self.capture_refreshed_token(resp.headers());

            let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
                .await
                .map_err(|e| format!("invalid_contacts_api_list_json: {e}"))?;

            let batch = json
                .pointer("/data/contacts")
                .or_else(|| json.get("contacts"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            let count = batch.len();
            all_contacts.extend(batch);
            if count < PAGE_LIMIT {
                break;
            }
            offset += count;
        }

        Ok(all_contacts)
    }

    pub async fn create_api_contact(
        &self,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/contacts", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("contacts_api_create_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("contacts_api_create_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_contacts_api_create_json: {e}"))?;

        Ok(json
            .pointer("/data/contact")
            .or_else(|| json.get("contact"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn update_api_contact(
        &self,
        token: &str,
        contact_id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/contacts/{}",
            self.base_url,
            encode_path_segment(contact_id)
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("contacts_api_update_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("contacts_api_update_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_contacts_api_update_json: {e}"))?;

        Ok(json
            .pointer("/data/contact")
            .or_else(|| json.get("contact"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn delete_api_contact(&self, token: &str, contact_id: &str) -> Result<(), String> {
        let url = format!(
            "{}/api/contacts/{}",
            self.base_url,
            encode_path_segment(contact_id)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("contacts_api_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("contacts_api_delete_http_{}", resp.status()))
    }

    pub async fn list_api_engram_projects(
        &self,
        token: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        let url = format!("{}/api/engram/projects", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("engram_api_projects_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("engram_api_projects_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_engram_api_projects_json: {e}"))?;

        Ok(json
            .pointer("/data/projects")
            .or_else(|| json.get("projects"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn create_api_engram_project(
        &self,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/engram/projects", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("engram_api_create_project_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("engram_api_create_project_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_engram_api_create_project_json: {e}"))?;

        Ok(json
            .pointer("/data/project")
            .or_else(|| json.get("project"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn list_api_engram_sources(
        &self,
        token: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        const PAGE_LIMIT: usize = 200;
        const MAX_SOURCES: usize = 4000;
        let mut all = Vec::new();
        let mut offset = 0usize;

        while all.len() < MAX_SOURCES {
            let url = format!("{}/api/engram/sources", self.base_url);
            let resp = self
                .http
                .get(&url)
                .bearer_auth(token)
                .query(&[
                    ("include_content", "true"),
                    ("limit", &PAGE_LIMIT.to_string()),
                    ("offset", &offset.to_string()),
                ])
                .send()
                .await
                .map_err(|e| format!("engram_api_list_network_error: {e}"))?;

            if !resp.status().is_success() {
                return Err(format!("engram_api_list_http_{}", resp.status()));
            }

            let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
                .await
                .map_err(|e| format!("invalid_engram_api_list_json: {e}"))?;

            let batch = json
                .pointer("/data/sources")
                .or_else(|| json.get("sources"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            let count = batch.len();
            all.extend(batch);
            if count < PAGE_LIMIT {
                break;
            }
            offset += count;
        }

        Ok(all)
    }

    pub async fn create_api_engram_source(
        &self,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/engram/sources", self.base_url);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("engram_api_create_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("engram_api_create_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_engram_api_create_json: {e}"))?;

        Ok(json
            .pointer("/data/source")
            .or_else(|| json.get("source"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn update_api_engram_source(
        &self,
        token: &str,
        source_id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/engram/sources/{}",
            self.base_url,
            encode_path_segment(source_id)
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("engram_api_update_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("engram_api_update_http_{}", resp.status()));
        }

        let json = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_engram_api_update_json: {e}"))?;

        Ok(json
            .pointer("/data/source")
            .or_else(|| json.get("source"))
            .cloned()
            .unwrap_or(json))
    }

    pub async fn delete_api_engram_source(
        &self,
        token: &str,
        source_id: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/engram/sources/{}",
            self.base_url,
            encode_path_segment(source_id)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("engram_api_delete_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("engram_api_delete_http_{}", resp.status()))
    }

    pub async fn delete_api_engram_project(
        &self,
        token: &str,
        project_id: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/api/engram/projects/{}",
            self.base_url,
            encode_path_segment(project_id)
        );
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("engram_api_delete_project_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }

        Err(format!("engram_api_delete_project_http_{}", resp.status()))
    }

    pub async fn get_sync_changes(
        &self,
        token: &str,
        since_version: u64,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/sync/changes", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .query(&[("cursor", since_version), ("since", since_version)])
            .send()
            .await
            .map_err(|e| {
                format_transport_error("sync_changes_network_error", &e, self.tor_proxy)
            })?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("sync_changes_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_sync_changes_json: {e}"))
    }

    pub async fn get_vault_search_snapshot(
        &self,
        token: &str,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/vault/search-snapshot", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("snapshot_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("snapshot_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_snapshot_json: {e}"))
    }
}
