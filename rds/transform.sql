-- What the snapshot says about each database instance. One query, one row per
-- instance, security group and rule (one without a protocol if the group has
-- no rules or isn't in the snapshot), or, if there is any bad value, only one
-- row for each (code, message). Go adds what the rules say. It continues
-- internal/sgrule/rules.sql, which has sg, rule and rule_fault.

-- Text that is not a JSON list reads as NULL, which the checks below report.
instance AS (
  SELECT *,
         coalesce(nullif(arn, ''), nullif(db_instance_identifier, ''), '(no ARN)') AS label,
         -- Only an endpoint at AWS has the database's own port. The local
         -- emulator shows 127.0.0.1 with a port of its own.
         CASE WHEN endpoint_address GLOB '*.amazonaws.com*' THEN endpoint_port END AS port,
         CASE WHEN json_valid(vpc_security_groups) THEN
           CASE json_type(vpc_security_groups) WHEN 'array' THEN vpc_security_groups END
         END AS groups
    FROM rds_db_instance
),
attached AS (
  SELECT DISTINCT i.arn, json_extract(i.groups, g.fullkey || '.VpcSecurityGroupId') AS group_id
    FROM instance i, json_each(i.groups) g
),

-- Missing and unknown values. None is guessed or read as safe.
fault(code, message) AS (
  SELECT 'E_DATABASE_ID', label || coalesce(' ("' || db_instance_identifier || '")', '') || ': identifier, account ID, region and ARN are missing or do not match'
    FROM instance
   WHERE (db_instance_identifier <> '' AND region <> '' AND length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'
          AND arn GLOB 'arn:aws*:rds:' || region || ':' || account_id || ':db:' || db_instance_identifier) IS NOT 1
  UNION ALL
  SELECT 'E_DATABASE_TWICE', arn || ' is stored ' || count(*) || ' times'
    FROM instance WHERE arn IS NOT NULL GROUP BY arn HAVING count(*) > 1
  UNION ALL
  -- The RDS API also returns Neptune and DocumentDB, which are not RDS.
  SELECT 'E_ENGINE_UNKNOWN', label || ': engine ' || coalesce('"' || engine || '"', '(missing)') || ' is not one of RDS'
    FROM instance
   WHERE (engine IN ('aurora', 'aurora-mysql', 'aurora-postgresql', 'mysql', 'mariadb', 'postgres')
          OR engine GLOB 'oracle-?*' OR engine GLOB 'sqlserver-?*' OR engine GLOB 'db2-?*'
          OR engine GLOB 'custom-oracle-?*' OR engine GLOB 'custom-sqlserver-?*') IS NOT 1
  UNION ALL
  SELECT 'E_PUBLICLY_ACCESSIBLE_UNKNOWN', label || ': publicly_accessible is ' || coalesce('"' || publicly_accessible || '"', 'missing')
    FROM instance WHERE (publicly_accessible IN (0, 1)) IS NOT 1
  UNION ALL
  SELECT 'E_STORAGE_ENCRYPTED_UNKNOWN', label || ': storage_encrypted is ' || coalesce('"' || storage_encrypted || '"', 'missing')
    FROM instance WHERE (storage_encrypted IN (0, 1)) IS NOT 1
  UNION ALL
  -- NULL and 0 are fine: a database that is being created has no port yet.
  SELECT 'E_PORT_UNKNOWN', label || ': endpoint_port is "' || endpoint_port || '"'
    FROM instance WHERE endpoint_port IS NOT NULL AND NOT (typeof(endpoint_port) = 'integer' AND endpoint_port BETWEEN 0 AND 65535)
  UNION ALL
  SELECT 'E_SECURITY_GROUPS_UNKNOWN', label || ': security groups are not a list of objects with a VpcSecurityGroupId'
    FROM instance i
   WHERE NOT EXISTS (SELECT 1 FROM json_each(i.groups))
      OR EXISTS (SELECT 1 FROM json_each(i.groups) g WHERE coalesce(json_extract(i.groups, g.fullkey || '.VpcSecurityGroupId'), '') NOT GLOB 'sg-?*')
  UNION ALL
  SELECT code, message FROM rule_fault
)

SELECT i.arn AS arn, i.publicly_accessible, i.storage_encrypted, i.engine, coalesce(i.db_cluster_identifier, '') AS cluster, coalesce(i.port, 0) AS port,
       a.group_id AS group_id, EXISTS (SELECT 1 FROM sg WHERE sg.group_id = a.group_id) AS is_known,
       r.protocol AS protocol, coalesce(r.from_port, 0) AS from_port, coalesce(r.to_port, 0) AS to_port, r.peer AS peer, NULL AS code, NULL AS message
  FROM instance i JOIN attached a ON a.arn = i.arn LEFT JOIN rule r ON r.group_id = a.group_id
 WHERE NOT EXISTS (SELECT 1 FROM fault) -- a bad value may not even have the type that Go reads
UNION ALL
SELECT NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, code, message FROM fault
ORDER BY arn, group_id, protocol, from_port, to_port, peer, code, message
