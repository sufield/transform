-- The snapshot tables as one CapturedEC2 document: a faithful copy, nulls
-- included. Columns that hold JSON text become JSON values; text that is not
-- JSON stays a string, for the schema to reject. A subquery's JSON is plain
-- text to json_object, hence json() around each.
SELECT json_object(
  'ec2_instance', json((
    SELECT json_group_array(json_object(
             'instance_id', instance_id,
             'arn', arn,
             'account_id', account_id,
             'region', region,
             'state', state,
             'public_ip', public_ip,
             'network_interfaces', json(CASE WHEN json_valid(network_interfaces) THEN network_interfaces ELSE json_quote(network_interfaces) END),
             'metadata_options', json(CASE WHEN json_valid(metadata_options) THEN metadata_options ELSE json_quote(metadata_options) END),
             'instance_profile_arn', instance_profile_arn)
             ORDER BY arn, instance_id)
      FROM ec2_instance)),
  '_snapshot_meta', json((
    SELECT json_group_array(json_object(
             'captured_at', captured_at,
             'account_id', account_id,
             'plugin_version', plugin_version,
             'schema_version', schema_version))
      FROM _snapshot_meta)))
