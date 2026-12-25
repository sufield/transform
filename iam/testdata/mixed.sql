-- One account whose principals get iam:CreateAccessKey every way a policy can
-- reach them. The labs hold no inline or group policies, so this fills the gap.
-- Expected create_access_key.present is in statements_test.go (mixedAnswers).
INSERT INTO iam_policy VALUES ('arn:aws:iam::000000000000:policy/keys', 'keys', '{"Statement":[{"Sid":"Keys","Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}]}');
INSERT INTO iam_group (arn, name, inline_policies, attached_policy_arns) VALUES
 ('arn:aws:iam::000000000000:group/keys-attached', 'keys-attached', NULL, '["arn:aws:iam::000000000000:policy/keys"]'),
 ('arn:aws:iam::000000000000:group/keys-inline', 'keys-inline', '[{"PolicyName":"group-keys","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":["iam:Create*"],"Resource":["arn:aws:iam::000000000000:user/*"]}]}}]', NULL),
 ('arn:aws:iam::000000000000:group/no-keys', 'no-keys', '[{"PolicyName":"deny-keys","PolicyDocument":{"Statement":{"Effect":"Deny","Action":"iam:*AccessKey*","Resource":"*"}}}]', '[]');
INSERT INTO iam_user (arn, name, groups, inline_policies, attached_policy_arns) VALUES
 ('arn:aws:iam::000000000000:user/group-attached-allow', 'group-attached-allow', '[{"Arn":"arn:aws:iam::000000000000:group/keys-attached"}]', NULL, NULL),
 ('arn:aws:iam::000000000000:user/group-deny', 'group-deny', '[{"Arn":"arn:aws:iam::000000000000:group/no-keys"}]', NULL, '["arn:aws:iam::000000000000:policy/keys"]'),
 ('arn:aws:iam::000000000000:user/group-inline-allow', 'group-inline-allow', '[{"Arn":"arn:aws:iam::000000000000:group/keys-inline"}]', NULL, '[]'),
 ('arn:aws:iam::000000000000:user/inline-allow', 'inline-allow', '[]', '[{"PolicyName":"own-keys","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"arn:aws:iam::000000000000:user/other-access"}]}}]', NULL),
 ('arn:aws:iam::000000000000:user/other-access', 'other-access', '[]', '[{"PolicyName":"read","PolicyDocument":{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}}]', NULL);
INSERT INTO iam_role (arn, name, assume_role_policy, inline_policies, attached_policy_arns) VALUES
 ('arn:aws:iam::000000000000:role/role-inline-allow', 'role-inline-allow', '{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}', '[{"PolicyName":"role-keys","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"IAM:createaccesskey","Resource":"*"}]}}]', NULL),
 ('arn:aws:iam::000000000000:role/role-no-access', 'role-no-access', '{"Statement":[]}', NULL, NULL);
