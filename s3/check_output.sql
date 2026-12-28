-- Every way an S3Snapshot (bound as JSON) breaks "each bucket, exactly once".
-- Written apart from transform.sql, so that a bucket lost there is found here.
WITH want(arn) AS (SELECT DISTINCT arn FROM s3_bucket),
     got(arn) AS (
       SELECT coalesce(json_extract(value, '$.id'), '(no id)') FROM json_each(?, '$.assets')),
     counted AS (
       SELECT arn, (SELECT count(*) FROM got WHERE got.arn = want.arn) AS n FROM want)
SELECT coalesce(arn, '(no ARN)') || ' appears ' || n || ' times, want exactly once' FROM counted WHERE n <> 1
UNION ALL
SELECT DISTINCT arn || ' is not a captured bucket' FROM got
 WHERE NOT EXISTS (SELECT 1 FROM want WHERE want.arn = got.arn)
