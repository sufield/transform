-- Whose addresses a VPC can meet: its own ranges, and those of each VPC on the
-- other side of an active peering. One row per range, and for a peered VPC also
-- per own range, route there and route back; Go checks that the ranges of the
-- routes fit. Runs after transform.sql, which checks every value but the
-- notation of a range.

WITH
side AS (
  SELECT id, requester_vpc_id AS vpc_id, requester_owner_id AS owner_id, requester_region AS region, requester_cidr_block_set AS ranges
    FROM vpc_peering_connection WHERE status_code = 'active'
  UNION
  SELECT id, accepter_vpc_id, accepter_owner_id, accepter_region, accepter_cidr_block_set
    FROM vpc_peering_connection WHERE status_code = 'active'
),
-- Only a table that is used counts. shortcut: the main table counts always, also
-- if every subnet has a table of its own; read the subnets to be exact.
-- Destination '' says that nobody knows: the VPC's route tables aren't in the
-- snapshot, as with a VPC of another account. Each VPC has at least one.
route AS (
  SELECT DISTINCT t.vpc_id, json_extract(r.value, '$.VpcPeeringConnectionId') AS peering_id,
         coalesce(json_extract(r.value, '$.DestinationCidrBlock'), json_extract(r.value, '$.DestinationPrefixListId')) AS destination
    FROM vpc_route_table t, json_each(t.routes) r
   WHERE json_extract(r.value, '$.State') = 'active' -- not blackhole
     AND EXISTS (SELECT 1 FROM json_each(t.associations) a
                  WHERE json_extract(a.value, '$.Main') = 1 OR json_extract(a.value, '$.SubnetId') IS NOT NULL)
  UNION
  SELECT vpc_id, id, '' FROM side
   WHERE NOT EXISTS (SELECT 1 FROM vpc_route_table t WHERE t.vpc_id = side.vpc_id)
)

SELECT vpc_id AS vpc_id, vpc_id AS owner, CASE WHEN title <> vpc_id THEN title ELSE '' END AS name, '' AS peering, '' AS account, '' AS region,
       json_extract(r.value, '$.CidrBlock') AS cidr, '' AS own, '' AS there, '' AS back
  FROM vpc, json_each(cidr_block_association_set) r
 WHERE json_extract(r.value, '$.CidrBlockState.State') = 'associated'
UNION ALL
SELECT me.vpc_id, other.vpc_id, coalesce((SELECT title FROM vpc WHERE vpc.vpc_id = other.vpc_id AND title <> vpc_id), ''), me.id, other.owner_id, other.region,
       json_extract(theirs.value, '$.CidrBlock'), json_extract(mine.value, '$.CidrBlock'), there.destination, back.destination
  FROM side me
  JOIN side other ON other.id = me.id AND other.vpc_id <> me.vpc_id
  JOIN route there ON there.vpc_id = me.vpc_id AND there.peering_id = me.id AND there.destination IS NOT NULL
  JOIN route back ON back.vpc_id = other.vpc_id AND back.peering_id = me.id AND back.destination IS NOT NULL,
       json_each(other.ranges) theirs, json_each(me.ranges) mine
ORDER BY vpc_id, owner, peering, cidr, own, there, back
