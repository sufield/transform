-- The inbound rules of each security group. One query, one row per group and
-- rule (one without a protocol if the group has no rules), or, if there is any
-- bad value in any table, only one row for each (code, message). Go decides which
-- ranges are private. It continues internal/sgrule/rules.sql, which has sg, rule
-- and rule_fault.

-- Text that is not a JSON list reads as NULL, which the checks below report.
net AS (
  SELECT *,
         coalesce(nullif(vpc_id, ''), nullif(title, ''), '(no VPC ID)') AS label,
         CASE WHEN json_valid(cidr_block_association_set) THEN
           CASE json_type(cidr_block_association_set) WHEN 'array' THEN cidr_block_association_set END
         END AS ranges
    FROM vpc
),
peering AS (
  SELECT *,
         coalesce(nullif(id, ''), '(no peering ID) from ' || requester_vpc_id || ' to ' || accepter_vpc_id, '(no peering ID)') AS label
    FROM vpc_peering_connection
),
-- The two sides of a peering that is active: only then AWS tells both ranges.
side AS (
  SELECT label, id, requester_vpc_id AS vpc_id, requester_owner_id AS owner_id, requester_region AS region, requester_cidr_block_set AS ranges
    FROM peering WHERE status_code = 'active'
  UNION ALL
  SELECT label, id, accepter_vpc_id, accepter_owner_id, accepter_region, accepter_cidr_block_set
    FROM peering WHERE status_code = 'active'
),
route_table AS (
  SELECT *,
         coalesce(nullif(route_table_id, ''), '(no route table ID)') AS label,
         CASE WHEN json_valid(associations) THEN
           CASE json_type(associations) WHEN 'array' THEN associations END
         END AS used_by,
         CASE WHEN json_valid(routes) THEN
           CASE json_type(routes) WHEN 'array' THEN routes END
         END AS list
    FROM vpc_route_table
),

-- Missing and unknown values. None is guessed or read as safe.
fault(code, message) AS (
  SELECT 'E_GROUP_ID', coalesce(nullif(arn, ''), '(no ARN)') || coalesce(' ("' || group_id || '")', '') || ': group ID, account ID, region and ARN are missing or do not match'
    FROM sg
   WHERE (group_id GLOB 'sg-?*' AND region <> '' AND length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'
          AND arn GLOB 'arn:aws*:ec2:' || region || ':' || account_id || ':security-group/' || group_id) IS NOT 1
  UNION ALL
  SELECT 'E_GROUP_VPC_UNKNOWN', coalesce(group_id, '(no group ID)') || ': the VPC is missing'
    FROM sg WHERE (vpc_id GLOB 'vpc-?*') IS NOT 1
  UNION ALL
  SELECT code, message FROM rule_fault
  UNION ALL
  SELECT 'E_VPC_ID', label || ': the VPC has no ID'
    FROM net WHERE (vpc_id GLOB 'vpc-?*') IS NOT 1
  UNION ALL
  SELECT 'E_VPC_TWICE', vpc_id || ' is stored ' || count(*) || ' times'
    FROM net WHERE vpc_id IS NOT NULL GROUP BY vpc_id HAVING count(*) > 1
  UNION ALL
  SELECT 'E_VPC_RANGES_UNKNOWN', label || ': its address ranges are missing or not readable'
    FROM net
   WHERE NOT EXISTS (SELECT 1 FROM json_each(net.ranges))
      OR EXISTS (SELECT 1 FROM json_each(net.ranges) r
                  WHERE r.type <> 'object' OR coalesce(json_extract(net.ranges, r.fullkey || '.CidrBlock'), '') = ''
                     OR coalesce(json_extract(net.ranges, r.fullkey || '.CidrBlockState.State'), '') = '')
  UNION ALL
  SELECT 'E_PEERING_UNKNOWN', label || ': the peering has no ID or no known status'
    FROM peering
   WHERE (id GLOB 'pcx-?*' AND status_code IN ('initiating-request', 'pending-acceptance', 'provisioning', 'active',
                                               'deleting', 'deleted', 'rejected', 'failed', 'expired')) IS NOT 1
  UNION ALL
  SELECT 'E_PEERING_UNKNOWN', label || ': the active peering has no VPC, account, region or address range on one side'
    FROM side
   WHERE (vpc_id GLOB 'vpc-?*' AND length(owner_id) = 12 AND owner_id NOT GLOB '*[^0-9]*' AND region <> '') IS NOT 1
      OR CASE WHEN json_valid(ranges) THEN json_type(ranges) END IS NOT 'array'
      OR CASE WHEN json_valid(ranges) THEN NOT EXISTS (SELECT 1 FROM json_each(side.ranges))
                OR EXISTS (SELECT 1 FROM json_each(side.ranges) r WHERE coalesce(json_extract(side.ranges, r.fullkey || '.CidrBlock'), '') = '') END
  UNION ALL
  SELECT 'E_ROUTES_UNKNOWN', label || ': the VPC, the associations or the routes are missing or not a list'
    FROM route_table WHERE (vpc_id GLOB 'vpc-?*') IS NOT 1 OR used_by IS NULL OR list IS NULL
  UNION ALL
  SELECT 'E_ROUTES_UNKNOWN', t.label || ': route ' || (r.key + 1) || ' has no readable state or destination'
    FROM route_table t, json_each(t.list) r
   WHERE r.type <> 'object'
      OR json_extract(t.list, r.fullkey || '.VpcPeeringConnectionId') IS NOT NULL
         AND (json_extract(t.list, r.fullkey || '.State') IS NULL
              OR coalesce(json_extract(t.list, r.fullkey || '.DestinationCidrBlock'), json_extract(t.list, r.fullkey || '.DestinationIpv6CidrBlock'),
                          json_extract(t.list, r.fullkey || '.DestinationPrefixListId'), '') = '')
)

SELECT sg.arn AS arn, sg.group_id AS group_id, sg.vpc_id AS vpc_id, r.protocol AS protocol, coalesce(r.from_port, 0) AS from_port, coalesce(r.to_port, 0) AS to_port,
       r.peer AS peer, coalesce(r.description, '') AS description, NULL AS code, NULL AS message
  FROM sg LEFT JOIN rule r ON r.group_id = sg.group_id
 WHERE NOT EXISTS (SELECT 1 FROM fault) -- a bad value may not even have the type that Go reads
UNION ALL
SELECT NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, code, message FROM fault
ORDER BY arn, protocol, from_port, to_port, peer, code, message
