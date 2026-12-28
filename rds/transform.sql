-- What the snapshot says about each database instance. One query, one row per
-- instance, security group and rule (one without a protocol if the group has
-- no rules or isn't in the snapshot), or, if there is any bad value, only one
-- row for each (code, message). Go adds what the rules say.

WITH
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

sg AS (
  SELECT *,
         CASE WHEN json_valid(ip_permissions) THEN
           CASE json_type(ip_permissions) WHEN 'array' THEN ip_permissions END
         END AS permissions
    FROM vpc_security_group
),
permission AS (
  SELECT sg.group_id, sg.permissions, p.key AS position, p.fullkey AS path,
         json_extract(sg.permissions, p.fullkey || '.IpProtocol') AS protocol,
         json_extract(sg.permissions, p.fullkey || '.FromPort') AS from_port,
         json_extract(sg.permissions, p.fullkey || '.ToPort') AS to_port
    FROM sg, json_each(sg.permissions) p
),
-- One row per rule: AWS puts the rules that differ only in their peer together.
rule AS (
  SELECT p.group_id, p.position, CASE p.protocol WHEN '6' THEN 'tcp' ELSE p.protocol END AS protocol, p.from_port, p.to_port,
         json_extract(p.permissions, e.fullkey || CASE list.key
           WHEN 'IpRanges' THEN '.CidrIp' WHEN 'Ipv6Ranges' THEN '.CidrIpv6'
           WHEN 'PrefixListIds' THEN '.PrefixListId' ELSE '.GroupId' END) AS peer
    FROM permission p, json_each(p.permissions, p.path) list, json_each(p.permissions, list.fullkey) e
   WHERE list.key IN ('IpRanges', 'Ipv6Ranges', 'PrefixListIds', 'UserIdGroupPairs') AND list.type <> 'null'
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
  SELECT 'E_GROUP_TWICE', group_id || ' is stored ' || count(*) || ' times'
    FROM sg WHERE group_id IS NOT NULL GROUP BY group_id HAVING count(*) > 1
  UNION ALL
  -- [] is a group without rules. NULL says that nobody knows.
  SELECT 'E_RULES_UNKNOWN', coalesce(group_id, '(no group ID)') || ': inbound rules are missing or not a list'
    FROM sg WHERE permissions IS NULL
  UNION ALL
  SELECT 'E_RULE_UNREADABLE', coalesce(p.group_id, '(no group ID)') || ': inbound rule ' || (p.position + 1) || ' has no readable protocol, ports or source'
    FROM permission p
   WHERE (typeof(p.protocol) = 'text' AND p.protocol <> ''
          AND (p.protocol IN ('-1', 'tcp', 'udp', 'icmp', 'icmpv6') OR p.protocol NOT GLOB '*[^0-9]*')) IS NOT 1
      OR p.protocol IN ('tcp', '6') AND (typeof(p.from_port) = 'integer' AND typeof(p.to_port) = 'integer'
                                         AND 0 <= p.from_port AND p.from_port <= p.to_port AND p.to_port <= 65535) IS NOT 1
      OR NOT EXISTS (SELECT 1 FROM rule r WHERE r.group_id IS p.group_id AND r.position = p.position)
      OR EXISTS (SELECT 1 FROM rule r WHERE r.group_id IS p.group_id AND r.position = p.position AND coalesce(r.peer, '') = '')
)

SELECT i.arn AS arn, i.publicly_accessible, i.storage_encrypted, i.engine, coalesce(i.db_cluster_identifier, '') AS cluster, coalesce(i.port, 0) AS port,
       a.group_id AS group_id, EXISTS (SELECT 1 FROM sg WHERE sg.group_id = a.group_id) AS is_known,
       r.protocol AS protocol, coalesce(r.from_port, 0) AS from_port, coalesce(r.to_port, 0) AS to_port, r.peer AS peer, NULL AS code, NULL AS message
  FROM instance i JOIN attached a ON a.arn = i.arn LEFT JOIN rule r ON r.group_id = a.group_id
 WHERE NOT EXISTS (SELECT 1 FROM fault) -- a bad value may not even have the type that Go reads
UNION ALL
SELECT NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, code, message FROM fault
ORDER BY arn, group_id, protocol, from_port, to_port, peer, code, message
