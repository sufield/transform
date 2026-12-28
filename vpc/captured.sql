-- The snapshot tables as one CapturedVPC document: a faithful copy, nulls
-- included. Columns that hold JSON text become JSON values; text that is not
-- JSON stays a string, for the schema to reject. A subquery's JSON is plain
-- text to json_object, hence json() around each.
SELECT json_object(
  'vpc_security_group', json((
    SELECT json_group_array(json_object(
             'group_id', group_id,
             'arn', arn,
             'account_id', account_id,
             'region', region,
             'vpc_id', vpc_id,
             'ip_permissions', json(CASE WHEN json_valid(ip_permissions) THEN ip_permissions ELSE json_quote(ip_permissions) END))
             ORDER BY arn, group_id)
      FROM vpc_security_group)),
  'vpc', json((
    SELECT json_group_array(json_object(
             'vpc_id', vpc_id,
             'title', title,
             'cidr_block_association_set', json(CASE WHEN json_valid(cidr_block_association_set) THEN cidr_block_association_set ELSE json_quote(cidr_block_association_set) END))
             ORDER BY vpc_id)
      FROM vpc)),
  'vpc_peering_connection', json((
    SELECT json_group_array(json_object(
             'id', id,
             'status_code', status_code,
             'requester_vpc_id', requester_vpc_id,
             'requester_owner_id', requester_owner_id,
             'requester_region', requester_region,
             'requester_cidr_block_set', json(CASE WHEN json_valid(requester_cidr_block_set) THEN requester_cidr_block_set ELSE json_quote(requester_cidr_block_set) END),
             'accepter_vpc_id', accepter_vpc_id,
             'accepter_owner_id', accepter_owner_id,
             'accepter_region', accepter_region,
             'accepter_cidr_block_set', json(CASE WHEN json_valid(accepter_cidr_block_set) THEN accepter_cidr_block_set ELSE json_quote(accepter_cidr_block_set) END))
             ORDER BY id, requester_region)
      FROM vpc_peering_connection)),
  'vpc_route_table', json((
    SELECT json_group_array(json_object(
             'route_table_id', route_table_id,
             'vpc_id', vpc_id,
             'associations', json(CASE WHEN json_valid(associations) THEN associations ELSE json_quote(associations) END),
             'routes', json(CASE WHEN json_valid(routes) THEN routes ELSE json_quote(routes) END))
             ORDER BY route_table_id)
      FROM vpc_route_table)),
  '_snapshot_meta', json((
    SELECT json_group_array(json_object(
             'captured_at', captured_at,
             'account_id', account_id,
             'plugin_version', plugin_version,
             'schema_version', schema_version))
      FROM _snapshot_meta)))
