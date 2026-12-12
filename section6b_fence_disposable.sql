-- Disposable prototype only. Every legitimate write must lock the same row
-- until COMMIT; deployment requires privileges that prevent all bypasses.
BEGIN;
CREATE SCHEMA fence_lab;
CREATE ROLE lab_reader NOLOGIN;
CREATE ROLE lab_writer NOLOGIN;
CREATE ROLE lab_controller NOLOGIN;
CREATE ROLE lab_admission NOLOGIN;
CREATE TABLE fence_lab.journal (payload text NOT NULL, observed_epoch bigint NOT NULL);
CREATE TABLE fence_lab.lease (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  epoch bigint NOT NULL CHECK (epoch >= 0),
  owner_id text,
  expires_at timestamptz NOT NULL,
  CHECK (owner_id IS NOT NULL OR expires_at = '-infinity'::timestamptz)
);
INSERT INTO fence_lab.lease VALUES (true, 0, NULL, '-infinity');
CREATE TABLE fence_lab.writes (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, payload text NOT NULL, observed_epoch bigint NOT NULL);

CREATE FUNCTION fence_lab.acquire(p_owner text, p_ttl interval) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE l fence_lab.lease%ROWTYPE; t timestamptz;
BEGIN
 IF p_owner IS NULL OR p_owner = '' OR p_ttl IS NULL OR p_ttl <= interval '0' OR p_ttl > interval '1 hour' THEN RAISE EXCEPTION 'invalid lease arguments'; END IF;
 SELECT * INTO STRICT l FROM fence_lab.lease WHERE singleton FOR UPDATE;
 t := clock_timestamp();
 IF l.owner_id IS NOT NULL AND l.expires_at > t THEN RAISE EXCEPTION 'lease busy'; END IF;
 UPDATE fence_lab.lease SET epoch = epoch + 1, owner_id = p_owner, expires_at = t + p_ttl WHERE singleton RETURNING epoch INTO l.epoch;
 RETURN l.epoch;
END $$;
CREATE FUNCTION fence_lab.renew(p_owner text, p_epoch bigint, p_ttl interval) RETURNS void LANGUAGE plpgsql AS $$
DECLARE l fence_lab.lease%ROWTYPE; t timestamptz;
BEGIN
 IF p_owner IS NULL OR p_owner = '' OR p_epoch IS NULL OR p_ttl IS NULL OR p_ttl <= interval '0' OR p_ttl > interval '1 hour' THEN RAISE EXCEPTION 'invalid lease arguments'; END IF;
 SELECT * INTO STRICT l FROM fence_lab.lease WHERE singleton FOR UPDATE;
 t := clock_timestamp();
 IF l.owner_id IS DISTINCT FROM p_owner OR l.epoch <> p_epoch OR l.expires_at <= t THEN RAISE EXCEPTION 'stale lease'; END IF;
 UPDATE fence_lab.lease SET expires_at = t + p_ttl WHERE singleton;
END $$;
CREATE FUNCTION fence_lab.release(p_owner text, p_epoch bigint) RETURNS void LANGUAGE plpgsql AS $$
DECLARE l fence_lab.lease%ROWTYPE;
BEGIN
 SELECT * INTO STRICT l FROM fence_lab.lease WHERE singleton FOR UPDATE;
 IF p_owner IS NULL OR p_epoch IS NULL OR l.owner_id IS DISTINCT FROM p_owner OR l.epoch <> p_epoch OR l.expires_at <= clock_timestamp() THEN RAISE EXCEPTION 'stale lease'; END IF;
 UPDATE fence_lab.lease SET owner_id = NULL, expires_at = '-infinity' WHERE singleton;
END $$;
CREATE FUNCTION fence_lab.held(p_owner text, p_epoch bigint) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
 SELECT EXISTS (SELECT FROM fence_lab.lease WHERE singleton AND owner_id = p_owner
                AND epoch = p_epoch AND expires_at > clock_timestamp());
$$;

CREATE FUNCTION fence_lab.admit() RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE l fence_lab.lease%ROWTYPE;
BEGIN
 -- The caller retains the row lock until transaction end.
 SELECT * INTO STRICT l FROM fence_lab.lease WHERE singleton FOR SHARE;
 IF l.owner_id IS NOT NULL AND l.expires_at > clock_timestamp() THEN
   RAISE EXCEPTION 'cold lease active';
 END IF;
 RETURN l.epoch;
END $$;

CREATE FUNCTION fence_lab.write_data(p_payload text) RETURNS bigint LANGUAGE sql
SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 INSERT INTO fence_lab.writes(payload, observed_epoch)
 VALUES (p_payload, fence_lab.admit()) RETURNING id;
$$;
CREATE FUNCTION fence_lab.append_journal(p_payload text) RETURNS void LANGUAGE sql
SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 INSERT INTO fence_lab.journal(payload, observed_epoch) VALUES (p_payload, fence_lab.admit());
$$;

-- Keep write functions out of the cluster administrator's security context.
GRANT USAGE ON SCHEMA fence_lab TO lab_reader, lab_writer, lab_controller, lab_admission;
GRANT CREATE ON SCHEMA fence_lab TO lab_admission;
ALTER FUNCTION fence_lab.write_data(text) OWNER TO lab_admission;
ALTER FUNCTION fence_lab.append_journal(text) OWNER TO lab_admission;
REVOKE CREATE ON SCHEMA fence_lab FROM lab_admission;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA fence_lab FROM PUBLIC;
GRANT SELECT ON fence_lab.writes, fence_lab.journal TO lab_reader;
GRANT SELECT, UPDATE ON fence_lab.lease TO lab_controller;
GRANT SELECT, UPDATE(singleton) ON fence_lab.lease TO lab_admission;
GRANT INSERT ON fence_lab.writes, fence_lab.journal TO lab_admission;
GRANT SELECT(id) ON fence_lab.writes TO lab_admission;
GRANT EXECUTE ON FUNCTION fence_lab.admit() TO lab_admission;
GRANT EXECUTE ON FUNCTION fence_lab.write_data(text), fence_lab.append_journal(text) TO lab_writer;
GRANT EXECUTE ON FUNCTION fence_lab.acquire(text, interval), fence_lab.renew(text, bigint, interval),
 fence_lab.release(text, bigint), fence_lab.held(text, bigint) TO lab_controller;
COMMIT;