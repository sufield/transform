package iam

import (
	"slices"
	"strings"
	"testing"
)

// The policies are those that AWS documents, read 2026-12-31: the managed ones in
// its Managed Policy Reference, the others at the address beside them.
var everyday = []struct {
	name string
	want string // "" is only shown
	doc  string
}{
	{"AWSLambdaBasicExecutionRole", "limited", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`},
	{"AWSLambdaVPCAccessExecutionRole", "limited", `{"Version":"2012-10-17","Statement":[{"Sid":"AWSLambdaVPCAccessExecutionPermissions","Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents","ec2:CreateNetworkInterface","ec2:DescribeNetworkInterfaces","ec2:DescribeSubnets","ec2:DeleteNetworkInterface","ec2:AssignPrivateIpAddresses","ec2:UnassignPrivateIpAddresses"],"Resource":"*"}]}`},
	{"AmazonECSTaskExecutionRolePolicy", "limited", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ecr:GetAuthorizationToken","ecr:BatchCheckLayerAvailability","ecr:GetDownloadUrlForLayer","ecr:BatchGetImage","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`},
	// sensitive is right: logs:PutRetentionPolicy on * can make every log in the account expire.
	{"CloudWatchAgentServerPolicy", "sensitive", `{"Version":"2012-10-17","Statement":[{"Sid":"CWACloudWatchServerPermissions","Effect":"Allow","Action":["cloudwatch:PutMetricData","cloudwatch:PutProfileRecords","ec2:DescribeVolumes","ec2:DescribeTags","logs:PutLogEvents","logs:PutRetentionPolicy","logs:DescribeLogStreams","logs:DescribeLogGroups","logs:CreateLogStream","logs:CreateLogGroup","xray:PutTraceSegments","xray:PutTelemetryRecords","xray:GetSamplingRules","xray:GetSamplingTargets","xray:GetSamplingStatisticSummaries"],"Resource":"*"},{"Sid":"CWASSMServerPermissions","Effect":"Allow","Action":["ssm:GetParameter"],"Resource":"arn:aws:ssm:*:*:parameter/AmazonCloudWatch-*"}]}`},
	// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_my-sec-creds-self-manage.html
	{"own password, access keys and MFA", "limited", `{"Version":"2012-10-17","Statement":[{"Sid":"AllowViewAccountInfo","Effect":"Allow","Action":["iam:GetAccountPasswordPolicy","iam:ListVirtualMFADevices"],"Resource":"*"},{"Sid":"AllowManageOwnPasswords","Effect":"Allow","Action":["iam:ChangePassword","iam:GetUser"],"Resource":"arn:aws:iam::*:user/${aws:username}"},{"Sid":"AllowManageOwnAccessKeys","Effect":"Allow","Action":["iam:CreateAccessKey","iam:DeleteAccessKey","iam:ListAccessKeys","iam:UpdateAccessKey","iam:GetAccessKeyLastUsed"],"Resource":"arn:aws:iam::*:user/${aws:username}"},{"Sid":"AllowManageOwnSigningCertificates","Effect":"Allow","Action":["iam:DeleteSigningCertificate","iam:ListSigningCertificates","iam:UpdateSigningCertificate","iam:UploadSigningCertificate"],"Resource":"arn:aws:iam::*:user/${aws:username}"},{"Sid":"AllowManageOwnSSHPublicKeys","Effect":"Allow","Action":["iam:DeleteSSHPublicKey","iam:GetSSHPublicKey","iam:ListSSHPublicKeys","iam:UpdateSSHPublicKey","iam:UploadSSHPublicKey"],"Resource":"arn:aws:iam::*:user/${aws:username}"},{"Sid":"AllowManageOwnGitCredentials","Effect":"Allow","Action":["iam:CreateServiceSpecificCredential","iam:DeleteServiceSpecificCredential","iam:ListServiceSpecificCredentials","iam:ResetServiceSpecificCredential","iam:UpdateServiceSpecificCredential"],"Resource":"arn:aws:iam::*:user/${aws:username}"},{"Sid":"AllowManageOwnVirtualMFADevice","Effect":"Allow","Action":["iam:CreateVirtualMFADevice"],"Resource":"arn:aws:iam::*:mfa/*"},{"Sid":"AllowManageOwnUserMFA","Effect":"Allow","Action":["iam:DeactivateMFADevice","iam:EnableMFADevice","iam:ListMFADevices","iam:ResyncMFADevice"],"Resource":"arn:aws:iam::*:user/${aws:username}"},{"Sid":"DenyAllExceptListedIfNoMFA","Effect":"Deny","NotAction":["iam:CreateVirtualMFADevice","iam:EnableMFADevice","iam:GetUser","iam:GetMFADevice","iam:ListMFADevices","iam:ListVirtualMFADevices","iam:ResyncMFADevice","sts:GetSessionToken"],"Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}]}`},
	{"AmazonS3ReadOnlyAccess", "sensitive", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*","s3:Describe*","s3-object-lambda:Get*","s3-object-lambda:List*"],"Resource":"*"}]}`},
	{"AmazonSSMManagedInstanceCore", "sensitive", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ssm:DescribeAssociation","ssm:GetDeployablePatchSnapshotForInstance","ssm:GetDocument","ssm:DescribeDocument","ssm:GetManifest","ssm:GetParameter","ssm:GetParameters","ssm:ListAssociations","ssm:ListInstanceAssociations","ssm:PutInventory","ssm:PutComplianceItems","ssm:PutConfigurePackageResult","ssm:UpdateAssociationStatus","ssm:UpdateInstanceAssociationStatus","ssm:UpdateInstanceInformation"],"Resource":"*"},{"Effect":"Allow","Action":["ssmmessages:CreateControlChannel","ssmmessages:CreateDataChannel","ssmmessages:OpenControlChannel","ssmmessages:OpenDataChannel"],"Resource":"*"},{"Effect":"Allow","Action":["ec2messages:AcknowledgeMessage","ec2messages:DeleteMessage","ec2messages:FailMessage","ec2messages:GetEndpoint","ec2messages:GetMessages","ec2messages:SendReply"],"Resource":"*"}]}`},
	// https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-ECS.html
	{"deploys to ECS", "", `{"Version":"2012-10-17","Statement":[{"Sid":"TaskDefinitionPermissions","Effect":"Allow","Action":["ecs:DescribeTaskDefinition","ecs:RegisterTaskDefinition"],"Resource":["*"]},{"Sid":"ECSServicePermissions","Effect":"Allow","Action":["ecs:DescribeServices","ecs:UpdateService"],"Resource":["arn:aws:ecs:*:111122223333:service/main/*"]},{"Sid":"ECSTagResource","Effect":"Allow","Action":["ecs:TagResource"],"Resource":["arn:aws:ecs:*:111122223333:task-definition/app:*"],"Condition":{"StringEquals":{"ecs:CreateAction":["RegisterTaskDefinition"]}}},{"Sid":"IamPassRolePermissions","Effect":"Allow","Action":"iam:PassRole","Resource":["arn:aws:iam::111122223333:role/task"],"Condition":{"StringEquals":{"iam:PassedToService":["ecs.amazonaws.com","ecs-tasks.amazonaws.com"]}}}]}`},
	// https://github.com/aws-actions/aws-lambda-deploy#permissions
	{"deploys to Lambda", "", `{"Version":"2012-10-17","Statement":[{"Sid":"LambdaDeployPermissions","Effect":"Allow","Action":["lambda:GetFunctionConfiguration","lambda:CreateFunction","lambda:UpdateFunctionCode","lambda:UpdateFunctionConfiguration","lambda:PublishVersion"],"Resource":"arn:aws:lambda:us-east-1:111122223333:function:app"},{"Sid":"PassRolesDefinition","Effect":"Allow","Action":["iam:PassRole"],"Resource":["arn:aws:iam::111122223333:role/fn"]}]}`},
}

// behind lists the actions of doc that make it sensitive.
func behind(t *testing.T, doc string) (out []string) {
	d, bad := parseDocument("test", doc, false)
	if bad != nil {
		t.Fatal(bad)
	}
	p := principal{policies: []policy{{Doc: d}}}
	for _, action := range sensitiveActions().all {
		if names(p, action) && anywhere(p, []string{action}, clock{}) != nil {
			out = append(out, action)
		}
	}
	return out
}

// What everyday targets are, so that sensitive still says something.
func TestReachesEveryday(t *testing.T) {
	for _, c := range everyday {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			logs := managed(t, db, "logs", everyday[0].doc)
			for name, service := range map[string]string{"task": `"ecs-tasks.amazonaws.com"`, "fn": `"lambda.amazonaws.com"`} {
				exec(t, db, `UPDATE iam_role SET attached_policy_arns = json_array(?) WHERE arn = ?`, logs, serviceRole(t, db, name, trusts(service)))
			}
			me, path := user(t, db, "u"), "update_trust_policy"
			mine := can("iam:UpdateAssumeRolePolicy", acct+"role/x")
			if strings.HasPrefix(c.name, "own ") {
				path, mine = "create_access_key", can("iam:CreateAccessKey", user(t, db, "x", managed(t, db, "p", c.doc)))
			} else {
				role(t, db, "x", managed(t, db, "p", c.doc))
			}
			exec(t, db, `UPDATE iam_user SET attached_policy_arns = json_array(?) WHERE arn = ?`, managed(t, db, "mine", policyDoc("", mine)), me)
			got, why := reachesOf(t, run(t, db), me)[path], behind(t, c.doc)
			if c.want == "" {
				t.Logf("%s, by %v", got, why)
			} else if got != c.want {
				t.Errorf("%s, want %s, by %v", got, c.want, why)
			} else {
				t.Logf("%s, by %v", got, slices.Compact(why))
			}
		})
	}
}
