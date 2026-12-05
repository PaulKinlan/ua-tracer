-- Indexes for the /traces and /api/traces filters that used to scan the whole table.
-- Each is (filter column, ts DESC, id) so a filtered, keyset-paged list reads only the rows it shows.
CREATE INDEX IF NOT EXISTS idx_traces_proto_ts_id ON traces (http_protocol, ts DESC, id);
CREATE INDEX IF NOT EXISTS idx_traces_js_ts_id ON traces (js_ran, ts DESC, id);
-- Country is stored upper-case, so the filter is a plain equality; the id column lets the
-- (ts DESC, id) keyset order come straight from the index. It supersedes idx_traces_country_ts.
CREATE INDEX IF NOT EXISTS idx_traces_country_ts_id ON traces (country, ts DESC, id);
DROP INDEX IF EXISTS idx_traces_country_ts;
