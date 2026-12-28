-- The snapshot tables as one CapturedLambda document: a faithful copy, nulls
-- included. Columns that hold JSON text become JSON values; text that is not
-- JSON stays a string, for the schema to reject. A subquery's JSON is plain
-- text to json_object, hence json() around each.
SELECT json_object(
  'lambda_function', json((
    SELECT json_group_array(json_object(
             'name', name,
             'arn', arn,
             'account_id', account_id,
             'region', region,
             'url_config', json(CASE WHEN json_valid(url_config) THEN url_config ELSE json_quote(url_config) END),
             'policy', json(CASE WHEN json_valid(policy) THEN policy ELSE json_quote(policy) END))
             ORDER BY arn, name)
      FROM lambda_function)),
  'lambda_alias', json((
    SELECT json_group_array(json_object(
             'name', name,
             'function_name', function_name,
             'alias_arn', alias_arn,
             'account_id', account_id,
             'region', region,
             'url_config', json(CASE WHEN json_valid(url_config) THEN url_config ELSE json_quote(url_config) END),
             'policy', json(CASE WHEN json_valid(policy) THEN policy ELSE json_quote(policy) END))
             ORDER BY alias_arn, name)
      FROM lambda_alias)),
  '_snapshot_meta', json((
    SELECT json_group_array(json_object(
             'captured_at', captured_at,
             'account_id', account_id,
             'plugin_version', plugin_version,
             'schema_version', schema_version))
      FROM _snapshot_meta)))
