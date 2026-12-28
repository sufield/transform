-- The start of a query on security groups: vpc_security_group's inbound rules,
-- one row each, and in rule_fault what can't be read. The caller's own query
-- continues it with its next table expression.

WITH
-- Text that is not a JSON list reads as NULL, which rule_fault reports.
sg AS (
  SELECT *,
         CASE WHEN json_valid(ip_permissions) THEN
           CASE json_type(ip_permissions) WHEN 'array' THEN ip_permissions END
         END AS permissions
    FROM vpc_security_group
),
permission AS (
  SELECT sg.group_id, quote(sg.group_id) AS group_key, -- never NULL, for IN
         sg.permissions, p.key AS position, p.fullkey AS path,
         json_extract(sg.permissions, p.fullkey || '.IpProtocol') AS protocol,
         json_extract(sg.permissions, p.fullkey || '.FromPort') AS from_port,
         json_extract(sg.permissions, p.fullkey || '.ToPort') AS to_port
    FROM sg, json_each(sg.permissions) p
),
-- One row per rule: AWS puts the rules that differ only in their peer together.
rule AS (
  SELECT p.group_id, p.group_key, p.position, CASE p.protocol WHEN '6' THEN 'tcp' ELSE p.protocol END AS protocol, p.from_port, p.to_port,
         json_extract(p.permissions, e.fullkey || CASE list.key
           WHEN 'IpRanges' THEN '.CidrIp' WHEN 'Ipv6Ranges' THEN '.CidrIpv6'
           WHEN 'PrefixListIds' THEN '.PrefixListId' ELSE '.GroupId' END) AS peer,
         json_extract(p.permissions, e.fullkey || '.Description') AS description
    FROM permission p, json_each(p.permissions, p.path) list, json_each(p.permissions, list.fullkey) e
   WHERE list.key IN ('IpRanges', 'Ipv6Ranges', 'PrefixListIds', 'UserIdGroupPairs') AND list.type <> 'null'
),
rule_fault(code, message) AS (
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
      -- IN runs once for all rules; EXISTS would run again for each
      OR (p.group_key, p.position) NOT IN (SELECT group_key, position FROM rule)
      OR (p.group_key, p.position) IN (SELECT group_key, position FROM rule WHERE coalesce(peer, '') = '')
),
