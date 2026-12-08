UPDATE signing_requests SET sealed = 1 WHERE EXISTS (SELECT 1 FROM artifacts a WHERE a.request_id = signing_requests.id);
