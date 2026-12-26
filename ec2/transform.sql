-- EC2 instances to Stave's aws_ec2_instance properties. One query, one row
-- per instance to write (arn, properties) or per bad value (code, message).
-- Go writes nothing if there is any bad value.

WITH
-- Each instance with its JSON columns read. Text that is not JSON reads as
-- NULL, which the checks below report.
instance AS (
  SELECT *,
         coalesce(nullif(instance_id, ''), arn, '(no instance ID)') AS name,
         -- Gone for good: left out. A stopped instance can start again: kept.
         coalesce(state IN ('terminated', 'shutting-down'), 0) AS gone,
         CASE WHEN json_valid(metadata_options) THEN json_extract(metadata_options, '$.HttpTokens') END AS http_tokens,
         CASE WHEN json_valid(metadata_options) THEN json_extract(metadata_options, '$.HttpEndpoint') END AS http_endpoint,
         CASE WHEN json_valid(network_interfaces) THEN
           CASE json_type(network_interfaces) WHEN 'array' THEN network_interfaces END
         END AS interfaces
    FROM ec2_instance
),

-- Missing and unknown values. None is guessed or read as safe.
fault(code, message) AS (
  SELECT 'E_STATE_UNKNOWN', name || ': state is ' || coalesce('"' || state || '"', 'missing')
    FROM instance
   WHERE state IS NULL OR state NOT IN ('pending', 'running', 'stopping', 'stopped', 'shutting-down', 'terminated')
  UNION ALL
  SELECT 'E_INSTANCE_ID', name || ': instance ID, account ID, region and ARN are missing or do not match'
    FROM instance
   WHERE NOT gone
     AND (instance_id GLOB 'i-?*' AND arn GLOB 'arn:aws*:ec2:' || region || ':' || account_id || ':instance/' || instance_id) IS NOT 1
  UNION ALL
  SELECT 'E_INSTANCE_TWICE', arn || ' is stored ' || count(*) || ' times'
    FROM instance WHERE arn IS NOT NULL GROUP BY arn HAVING count(*) > 1
  UNION ALL
  -- Checked even when the endpoint is disabled.
  SELECT 'E_HTTP_TOKENS_UNKNOWN', name || ': metadata option HttpTokens is ' || coalesce('"' || http_tokens || '"', 'missing')
    FROM instance
   WHERE NOT gone AND (http_tokens IS NULL OR http_tokens NOT IN ('required', 'optional'))
  UNION ALL
  SELECT 'E_HTTP_ENDPOINT_UNKNOWN', name || ': metadata option HttpEndpoint is ' || coalesce('"' || http_endpoint || '"', 'missing')
    FROM instance
   WHERE NOT gone AND (http_endpoint IS NULL OR http_endpoint NOT IN ('enabled', 'disabled'))
  UNION ALL
  -- An interface in another shape would hide its public address.
  SELECT 'E_NETWORK_INTERFACES_UNKNOWN', name || ': network interfaces are not a list of objects with a NetworkInterfaceId'
    FROM instance
   WHERE NOT gone
     AND (interfaces IS NULL OR EXISTS (
           SELECT 1 FROM json_each(interfaces) AS i
            WHERE json_type(interfaces, i.fullkey || '.NetworkInterfaceId') IS NOT 'text'))
),

fact AS (
  SELECT arn,
         -- A public IPv4 address on the instance or on any interface: AWS
         -- puts it in Association.PublicIp of the interface and of each of
         -- its private addresses.
         coalesce(public_ip, '') <> ''
           OR EXISTS (SELECT 1 FROM json_tree(interfaces) WHERE key = 'PublicIp' AND atom <> '') AS has_public_ip,
         -- What imdsv2_required means here: IMDSv1 can't be used on this
         -- instance, because tokens are required or the metadata service is
         -- off. Stave has no field for a disabled endpoint, and false would
         -- report a theft path that does not exist.
         http_tokens = 'required' OR http_endpoint = 'disabled' AS imdsv2_required
    FROM instance
   WHERE NOT gone
)

SELECT arn,
       json_object('compute', json_object(
         'kind', 'instance',
         'network', json_object(
           'has_public_ip', json(CASE WHEN has_public_ip THEN 'true' ELSE 'false' END),
           'imdsv2_required', json(CASE WHEN imdsv2_required THEN 'true' ELSE 'false' END)))) AS properties,
       NULL AS code,
       NULL AS message
  FROM fact
UNION ALL
SELECT NULL, NULL, code, message FROM fault
ORDER BY arn, code, message
