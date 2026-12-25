"""One name for the same action at every cloud vendor.

``iam:CreateUser`` at AWS, ``Add user`` in Entra ID and ``identity.users.create`` elsewhere are all ``user.create``.
A rule written for ``ala.cloud_action: user.create`` therefore covers every vendor, and an attacker who moves from one
cloud to the next leaves one comparable trail. The table is data: a vendor is added by adding patterns.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from ..schema.event import get, set_path

CLOUD_PRODUCTS = frozenset({"aws", "azure", "m365", "gcp", "kubernetes", "oci", "alibaba", "ibm", "okta", "github",
                            "bitbucket"})

# name -> {vendor: pattern over "<service>:<action>", matched from the start, upper/lower case ignored}
_K = r"io\.k8s\.(?:core|batch|apps|authorization\.rbac)[\w.]*\."
ACTIONS: dict[str, dict[str, str]] = {
    # who may do what
    "user.create": {
        "aws": r"iam:CreateUser$|identitystore:CreateUser$|cognito-idp:AdminCreateUser$",
        "azure": r":(Add user|Invite external user|Redeem external user invite)$", "m365": r"AzureActiveDirectory:Add user",
        "gcp": r"iam:.*CreateServiceAccount$|admin:CREATE_USER$", "oci": r".*:CreateUser$", "alibaba": r"(Ram|Ims):CreateUser$",
        "ibm": r"(iam-identity\.serviceid|user-management\.user)\.(create|invite)$|.*:iam-identity\.serviceid\.create$",
        "okta": r"okta:user\.lifecycle\.create$", "github": r"github:org\.(add_member|invite_member)$"},
    "user.delete": {
        "aws": r"iam:DeleteUser$", "azure": r":(Delete|Hard Delete|Disable) (user|account)$", "m365": r".*:Delete user",
        "gcp": r"iam:.*(Delete|Disable)ServiceAccount$|admin:(DELETE|SUSPEND)_USER$", "oci": r".*:DeleteUser$",
        "alibaba": r"(Ram|Ims):DeleteUser$", "okta": r"okta:user\.lifecycle\.(deactivate|delete\.initiated|suspend)$",
        "github": r"github:org\.remove_member$"},
    "key.create": {
        "aws": r"iam:(CreateAccessKey|CreateServiceSpecificCredential|UploadSigningCertificate|UploadSSHPublicKey)$",
        "azure": r":(Add service principal credentials|Update application . Certificates and secrets management|"
                 r"Add app role assignment to service principal credentials)", "m365": r".*:Add service principal credentials",
        "gcp": r"iam:.*(CreateServiceAccountKey|UploadServiceAccountKey)$|apikeys:.*CreateKey$|storage:storage\.hmacKeys\.create$",
        "oci": r".*:(CreateApiKey|UploadApiKey|CreateCustomerSecretKey|CreateAuthToken|CreateSmtpCredential|"
               r"CreateOAuthClientCredential)$", "alibaba": r"(Ram|Ims):CreateAccessKey$",
        "ibm": r".*iam-identity\.(user-apikey|serviceid-apikey|account-apikey)\.create$",
        "okta": r"okta:system\.api_token\.create$",
        "github": r"github:(personal_access_token\.(create|access_granted|request_created)|public_key\.create|"
                  r"deploy_key\.create|oauth_application\.generate_client_secret)$"},
    "key.reuse_or_reset": {
        "aws": r"iam:(UpdateLoginProfile|CreateLoginProfile|UpdateAccessKey|ResetServiceSpecificCredential)$",
        "azure": r":Reset (user )?password( \(by admin\))?$", "m365": r".*:Reset user password",
        "gcp": r"admin:CHANGE_PASSWORD$", "oci": r".*:(CreateOrResetUIPassword|UpdateUserState|CreateOrResetPassword)$",
        "alibaba": r"(Ram|Ims):(CreateLoginProfile|UpdateLoginProfile)$",
        "okta": r"okta:user\.account\.(reset_password|update_password|expire_password)$"},
    "role.grant": {
        "aws": r"iam:(Attach(User|Group|Role)Policy|Put(User|Group|Role)Policy|AddUserToGroup|CreatePolicyVersion|"
               r"SetDefaultPolicyVersion|UpdateAssumeRolePolicy|AddRoleToInstanceProfile)$|sso:CreateAccountAssignment$",
        "azure": r"MICROSOFT\.AUTHORIZATION:.*ROLEASSIGNMENTS/WRITE$|:(Add (eligible )?member to role.*|Add member to group|"
                 r"Add app role assignment.*|Add owner to (application|service principal|group))$",
        "m365": r".*:(Add member to role|Add member to group|Add-RoleGroupMember|New-ManagementRoleAssignment)",
        "gcp": r"(?!storage:).*SetIamPolicy$|admin:(ASSIGN_ROLE|GRANT_ADMIN_PRIVILEGE|ADD_GROUP_MEMBER)$",
        "kubernetes": r"kubernetes:(create|update|patch):(cluster)?rolebindings$",
        "oci": r".*:(AddUserToGroup|CreatePolicy|UpdatePolicy)$",
        "alibaba": r"(Ram|Ims|ResourceManager):(AttachPolicyTo(User|Group|Role)|AttachPolicy|AddUserToGroup|"
                   r"CreatePolicyVersion|SetDefaultPolicyVersion|UpdateRole)$",
        "ibm": r".*iam-(groups\.member\.add|am\.policy\.(create|update)|access-management\.policy\.(create|update))$",
        "okta": r"okta:(user\.account\.privilege\.grant|group\.privilege\.grant|group\.user_membership\.add|"
                r"iam\.resourceset\.bindings\.add)$",
        "github": r"github:(org\.update_member|team\.add_member|repo\.add_member|repo\.update_member|business\.add_admin)$"},
    "role.create": {
        "aws": r"iam:Create(Role|InstanceProfile)$", "azure": r"MICROSOFT\.AUTHORIZATION:.*ROLEDEFINITIONS/WRITE$|:Add role definition$",
        "gcp": r"iam:.*CreateRole$", "alibaba": r"(Ram|Ims):CreateRole$", "oci": r".*:Create(DynamicGroup|Group)$",
        "ibm": r".*iam-access-management\.role\.create$", "okta": r"okta:iam\.role\.create$",
        "kubernetes": r"kubernetes:(create|update|patch):(cluster)?roles$"},
    "role.assume": {
        "aws": r"sts:AssumeRole(WithSAML|WithWebIdentity)?$", "gcp": r"iamcredentials:.*GenerateAccessToken$",
        "alibaba": r"Sts:AssumeRole", "azure": r"MICROSOFT\.AUTHORIZATION:.*ELEVATEACCESS/ACTION$|"
                                              r":Add member to role completed \(PIM activation\)$"},
    "mfa.disable": {
        "aws": r"iam:(DeactivateMFADevice|DeleteVirtualMFADevice)$",
        "azure": r":(Disable Strong Authentication|User deleted security info|Admin deleted security info)$",
        "m365": r".*:Disable Strong Authentication", "gcp": r"admin:(TURN_OFF_2_STEP_VERIFICATION|"
        r"UNENROLL_USER_FROM_STRONG_AUTH|ALLOW_STRONG_AUTHENTICATION|ENFORCE_STRONG_AUTHENTICATION)$|login:2sv_disable$",
        "oci": r".*:DeleteMfaTotpDevice$", "alibaba": r"(Ram|Ims):(UnbindMFADevice|DeleteVirtualMFADevice)$",
        "ibm": r".*iam-identity\.account-settings\.update$",
        "okta": r"okta:user\.mfa\.factor\.(deactivate|reset_all|suspend)$", "github": r"github:org\.disable_two_factor_requirement$"},
    "mfa.register": {
        "aws": r"iam:(EnableMFADevice|CreateVirtualMFADevice)$", "azure": r":(User|Admin) registered (all required )?security info$",
        "okta": r"okta:(user\.mfa\.factor\.activate|device\.enrollment\.create)$", "gcp": r"login:2sv_enroll$",
        "oci": r".*:(ActivateMfaTotpDevice|CreateMfaTotpDevice)$", "alibaba": r"(Ram|Ims):(BindMFADevice|CreateVirtualMFADevice)$"},
    "access_policy.change": {
        "aws": r"iam:(UpdateAccountPasswordPolicy|DeleteAccountPasswordPolicy)$",
        "azure": r":(Add|Update|Delete) (conditional access policy|named location|authorization policy)$|"
                 r":Authentication Methods Policy Update$",
        "m365": r".*:(Update|Delete|Add) conditional access policy|.*:Set-(OrganizationConfig|AuthenticationPolicy)$",
        "gcp": r"accesscontextmanager:.*(Update|Delete|Replace)(AccessPolicy|AccessLevel|ServicePerimeter)|"
               r"admin:(CHANGE_APPLICATION_SETTING|CHANGE_ALLOWED_TWO_STEP_VERIFICATION_METHODS)$",
        "oci": r".*:(UpdateAuthenticationPolicy|UpdateNetworkSource)$", "alibaba": r"(Ram|Ims):(SetPasswordPolicy|SetSecurityPreference)$",
        "okta": r"okta:policy\.(lifecycle|rule)\.(update|deactivate|delete)$|okta:zone\.(update|deactivate|delete)$",
        "github": r"github:(org\.sso_response|business\.disable_saml|org\.disable_saml|ip_allow_list\.disable|protected_branch\.destroy)$"},
    "federation.change": {
        "aws": r"iam:(Create|Update|Delete)(SAML|OpenIDConnect)Provider",
        "azure": r":(Set domain authentication|Set federation settings on domain|Add (unverified|verified) domain|Verify domain)$",
        "m365": r".*:(Set domain authentication|Add-FederatedDomain|Set federation settings on domain|New-FederationTrust)",
        "gcp": r"iam:.*(Create|Update)WorkloadIdentityPool(Provider)?$|admin:(TOGGLE_SSO_ENABLED|CHANGE_SSO_SETTINGS)$",
        "oci": r".*:(Create|Update)IdentityProvider$", "alibaba": r"(Ram|Ims):(Create|Update)(SAML|OIDC)Provider$",
        "ibm": r".*iam-identity\.(idp|trustedprofile)\.(create|update)$", "okta": r"okta:system\.idp\.lifecycle\.(create|update|activate)$"},
    "app.consent": {
        "azure": r":(Consent to application|Add delegated permission grant|Add OAuth2PermissionGrant)$",
        "m365": r".*:(Consent to application|Add delegated permission grant|Add OAuth2PermissionGrant)",
        "gcp": r"token:authorize$|admin:AUTHORIZE_API_CLIENT_ACCESS$|admin:ADD_APPLICATION$",
        "okta": r"okta:app\.oauth2\.as\.consent\.grant$|okta:application\.lifecycle\.create$",
        "github": r"github:(oauth_authorization\.create|integration_installation\.create|org\.oauth_app_access_approved)$"},
    "app_password.create": {"azure": r":(Create|Add) app password$", "m365": r".*:(Create|Add) app password",
                            "gcp": r"login:app_password_create$|admin:CREATE_APPLICATION_SPECIFIC_PASSWORD$"},
    # keeping watch
    "logging.disable": {
        "aws": r"cloudtrail:(StopLogging|DeleteTrail|DeleteEventDataStore|StopEventDataStoreIngestion)$|"
               r"logs:(DeleteLogGroup|DeleteLogStream|DeleteDestination)$|s3:DeleteBucketLogging$|"
               r"ec2:DeleteFlowLogs$|route53resolver:(Delete|Disassociate)ResolverQueryLogConfig$|config:(StopConfigurationRecorder|"
               r"DeleteConfigurationRecorder|DeleteDeliveryChannel)$|wafv2:DeleteLoggingConfiguration$",
        "azure": r"MICROSOFT\.INSIGHTS:.*(DIAGNOSTICSETTINGS|ACTIVITYLOGALERTS|LOGPROFILES)/DELETE$|"
                 r"MICROSOFT\.NETWORK:.*FLOWLOGS/DELETE$|MICROSOFT\.OPERATIONALINSIGHTS:.*WORKSPACES/DELETE$|"
                 r"MICROSOFT\.EVENTHUB:.*(NAMESPACES|EVENTHUBS)/DELETE$",
        "m365": r".*:(Set-AdminAuditLogConfig|Set-MailboxAuditBypassAssociation|Remove-UnifiedAuditLogRetentionPolicy)$",
        "gcp": r"logging:.*(DeleteSink|UpdateSink|DeleteLog|DeleteBucket|UpdateBucket|CreateExclusion|UpdateExclusion)$",
        "oci": r".*:(DeleteLog|DeleteLogGroup|DeleteServiceConnector|DeactivateServiceConnector|DeleteUnifiedAgentConfiguration)$",
        "alibaba": r"(Actiontrail|ActionTrail):(StopLogging|DeleteTrail|UpdateTrail)$|Sls:(DeleteProject|DeleteLogStore)$",
        "ibm": r"(.*\.)?(logdnaat|logs|atracker)[\w-]*\.(\w+\.)?(target|route|instance|log|policy)[\w.-]*\.delete$",
        "okta": r"okta:system\.log_stream\.lifecycle\.(deactivate|delete)$",
        "github": r"github:(audit_log_streaming\.(destroy|update)|business\.disable_audit_log_streaming|org\.audit_log_git_event_export)$"},
    "detection.disable": {
        "aws": r"guardduty:(DeleteDetector|UpdateDetector|StopMonitoringMembers|DisassociateMembers|DisassociateFrom\w+|"
               r"DeleteMembers|CreateIPSet|CreateFilter|DeletePublishingDestination)$|securityhub:(DisableSecurityHub|"
               r"BatchDisableStandards|DeleteMembers|DisassociateMembers|UpdateStandardsControl)$|macie2:DisableMacie$|"
               r"inspector2:Disable$|access-analyzer:DeleteAnalyzer$|detective:DeleteGraph$|"
               r"monitoring:(DeleteAlarms|DisableAlarmActions)$|wafv2:(DeleteWebACL|DisassociateWebACL)$|"
               r"config:DeleteConfigRule$|events:(DisableRule|DeleteRule|RemoveTargets)$",
        "azure": r"MICROSOFT\.SECURITY:.*(PRICINGS/WRITE|AUTOPROVISIONINGSETTINGS/WRITE|ALERTSSUPPRESSIONRULES/WRITE|"
                 r"AUTOMATIONS/DELETE)$|MICROSOFT\.SECURITYINSIGHTS:.*(ALERTRULES|DATACONNECTORS|AUTOMATIONRULES)/DELETE$|"
                 r"MICROSOFT\.NETWORK:.*(AZUREFIREWALLS|FIREWALLPOLICIES|APPLICATIONGATEWAYWEBAPPLICATIONFIREWALLPOLICIES|"
                 r"DDOSPROTECTIONPLANS)/DELETE$",
        "m365": r".*:(Disable-SafeLinksRule|Disable-SafeAttachmentRule|Disable-AntiPhishRule|Remove-SafeLinksPolicy|"
                r"Remove-AntiPhishPolicy|Remove-DlpCompliancePolicy|Set-TransportRule|New-TransportRule|"
                r"Set-HostedContentFilterPolicy)$",
        "gcp": r"securitycenter:.*(UpdateMuteConfig|CreateMuteConfig|SetMute|BulkMuteFindings|UpdateSecurityCenterSettings|"
               r"DeleteNotificationConfig)$|monitoring:.*DeleteAlertPolicy$|compute:.*securityPolicies\.(delete|patch|removeRule)$",
        "oci": r".*:(DeleteTarget|UpdateCloudGuardConfiguration|DeleteDetectorRecipe|DeleteResponderRecipe|"
               r"DeleteSecurityZone|DeleteAlarm)$",
        "alibaba": r"Sas:(ModifyStartVulScan|OperateSuspiciousTargetConfig|HandleSecurityEvents|ModifyPushAllTask|"
                   r"OperationSuspEvents|DeleteLoginBaseConfig)$|(Cloudfw|Waf-openapi):(Delete|Disable)\w+$",
        "ibm": r".*(security-advisor|sysdig|compliance)[\w.-]*\.(delete|disable)$",
        "okta": r"okta:(system\.threatinsight\.(update|disable)|security\.threat\.configuration\.update)$",
        "github": r"github:(repository_secret_scanning\w*\.disable|repository_vulnerability_alerts\.disable|"
                  r"org\.(advanced_security_disabled\w*|secret_scanning\w*disable\w*)|dependabot_alerts\.disable|"
                  r"secret_scanning_push_protection\.\w*bypass\w*)$"},
    # network
    "firewall.change": {
        "aws": r"ec2:(AuthorizeSecurityGroup(In|E)gress|ModifySecurityGroupRules|CreateNetworkAclEntry|ReplaceNetworkAclEntry|"
               r"CreateSecurityGroup)$", "azure": r"MICROSOFT\.NETWORK:.*(SECURITYRULES|NETWORKSECURITYGROUPS)/WRITE$|"
        r"MICROSOFT\.SQL:.*FIREWALLRULES/WRITE$", "gcp": r"compute:.*firewalls\.(insert|patch|update)$|compute:.*firewallPolicies\.addRule$",
        "oci": r".*:(UpdateSecurityList|CreateSecurityList|AddNetworkSecurityGroupSecurityRules|"
               r"UpdateNetworkSecurityGroupSecurityRules)$",
        "alibaba": r"Ecs:(AuthorizeSecurityGroup(Egress)?|ModifySecurityGroupRule)$|Rds:ModifySecurityIps$",
        "ibm": r".*is\.(security-group|network-acl)[\w.-]*\.(create|update)$"},
    "network.route": {
        "aws": r"ec2:(CreateRoute|ReplaceRoute|CreateVpcPeeringConnection|AcceptVpcPeeringConnection|CreateVpnConnection|"
               r"AttachInternetGateway|CreateTransitGateway\w*|CreateClientVpnEndpoint)$",
        "azure": r"MICROSOFT\.NETWORK:.*(ROUTETABLES/ROUTES|VIRTUALNETWORKPEERINGS|VPNGATEWAYS|VIRTUALNETWORKGATEWAYS)/WRITE$",
        "gcp": r"compute:.*(routes\.insert|networks\.addPeering|vpnTunnels\.insert|routers\.insert)$",
        "oci": r".*:(UpdateRouteTable|CreateLocalPeeringGateway|ConnectRemotePeeringConnections|CreateInternetGateway)$",
        "alibaba": r"Vpc:(CreateRouteEntry|CreateVpnConnection)$|Cbn:\w+$|VpcPeer:Create\w+$"},
    "traffic.mirror": {
        "aws": r"ec2:(CreateTrafficMirrorSession|CreateTrafficMirrorTarget|CreateTrafficMirrorFilter|CreateTrafficMirrorFilterRule)$",
        "azure": r"MICROSOFT\.NETWORK:.*(PACKETCAPTURES|VIRTUALNETWORKTAPS)/WRITE$|MICROSOFT\.NETWORK:.*STARTPACKETCAPTURE/ACTION$",
        "gcp": r"compute:.*packetMirrorings\.(insert|patch)$", "oci": r".*:(CreateVtap|UpdateVtap|CreateCaptureFilter)$",
        "alibaba": r"Vpc:CreateTrafficMirror(Session|Filter)$"},
    "dns.change": {
        "aws": r"route53:(ChangeResourceRecordSets|DisassociateVPCFromHostedZone|DeleteHostedZone)$|route53domains:TransferDomain\w*$",
        "azure": r"MICROSOFT\.NETWORK:.*DNSZONES/\w+/(WRITE|DELETE)$", "gcp": r"dns:.*(changes\.create|managedZones\.(delete|patch)|resourceRecordSets\.\w+)$",
        "oci": r".*:(PatchZoneRecords|UpdateZoneRecords|PatchDomainRecords)$", "alibaba": r"Alidns:(AddDomainRecord|UpdateDomainRecord|DeleteDomainRecord)$"},
    # data
    "storage.policy": {
        "aws": r"s3:(PutBucketPolicy|PutBucketAcl|PutObjectAcl|DeleteBucketPublicAccessBlock|PutBucketPublicAccessBlock|"
               r"PutAccountPublicAccessBlock|DeleteAccountPublicAccessBlock|PutBucketCors|PutBucketWebsite)$",
        "azure": r"MICROSOFT\.STORAGE:.*(STORAGEACCOUNTS|CONTAINERS)/WRITE$",
        "gcp": r"storage:storage\.(setIamPermissions|buckets\.update|buckets\.patch|objects\.setIamPermissions)$",
        "oci": r".*:(UpdateBucket|CreatePreauthenticatedRequest|CreateBucket)$",
        "alibaba": r"Oss:(PutBucketAcl|PutBucketPolicy|PutObjectAcl|PutBucketPublicAccessBlock|DeleteBucketPublicAccessBlock)$",
        "ibm": r".*cloud-object-storage\.(bucket-(acl|public-access-block|cors|website)|object-acl)\.(create|update|delete)$"},
    "storage.lifecycle": {
        "aws": r"s3:(PutBucketLifecycle(Configuration)?|PutBucketVersioning|PutBucketObjectLockConfiguration|PutLifecycleConfiguration)$",
        "azure": r"MICROSOFT\.STORAGE:.*MANAGEMENTPOLICIES/WRITE$", "oci": r".*:PutObjectLifecyclePolicy$",
        "alibaba": r"Oss:(PutBucketLifecycle|PutBucketVersioning)$", "ibm": r".*cloud-object-storage\.bucket-lifecycle\.(create|update)$"},
    "storage.replicate": {
        "aws": r"s3:PutBucketReplication(Configuration)?$|datasync:(CreateTask|StartTaskExecution)$", "oci": r".*:CreateReplicationPolicy$",
        "gcp": r"storagetransfer:.*(CreateTransferJob|RunTransferJob)$", "azure": r"MICROSOFT\.STORAGE:.*OBJECTREPLICATIONPOLICIES/WRITE$",
        "alibaba": r"Oss:PutBucketReplication$"},
    "storage.delete": {
        "aws": r"s3:(DeleteBucket|DeleteObjects?|REST\.DELETE\.(BUCKET|OBJECT)|BATCH\.DELETE\.OBJECT)$|rds:Delete(DBInstance|DBCluster|DBSnapshot|DBClusterSnapshot)$|"
               r"dynamodb:DeleteTable$|elasticfilesystem:DeleteFileSystem$|ec2:Delete(Volume|Snapshot)$",
        "azure": r"MICROSOFT\.(STORAGE:.*STORAGEACCOUNTS|SQL:.*(SERVERS|DATABASES)|DOCUMENTDB:.*DATABASEACCOUNTS|"
                 r"COMPUTE:.*(DISKS|SNAPSHOTS))/DELETE$",
        "gcp": r"storage:storage\.(buckets|objects)\.delete$|cloudsql:cloudsql\.(instances|databases|backupRuns)\.delete$|"
               r"compute:.*(disks|snapshots)\.delete$|bigquery:.*(DeleteDataset|DeleteTable)$",
        "oci": r".*:(DeleteBucket|DeleteObject|BatchDeleteObjects|TerminateAutonomousDatabase|TerminateDbSystem|DeleteVolume|"
               r"DeleteBootVolume)$", "alibaba": r"Oss:(DeleteBucket|DeleteObject|DeleteMultipleObjects)$|Rds:(DeleteDBInstance|"
        r"DestroyDBInstance|DeleteBackup)$|Ecs:(DeleteDisk|DeleteSnapshot)$",
        "ibm": r".*cloud-object-storage\.(bucket|object)\.delete$|.*is\.(volume|snapshot)\.\w+\.delete$|.*databases[\w.-]*\.delete$",
        "github": r"github:repo\.destroy$", "bitbucket": r"bitbucket:Repositories: Repository deleted$"},
    "storage.list": {
        "aws": r"s3:(ListBuckets|ListObjects|ListObjectsV2|REST\.GET\.BUCKET|GetBucketAcl|GetBucketPolicy|GetBucketPublicAccessBlock)$",
        "azure": r"storage:(ListContainers|ListBlobs)$", "gcp": r"storage:storage\.(buckets|objects)\.list$",
        "oci": r".*:(ListBuckets|ListObjects)$", "alibaba": r"Oss:(ListBuckets|GetService|ListObjects|GetBucket|GetBucketAcl)$",
        "ibm": r".*cloud-object-storage\.(instance|bucket)\.list$"},
    "storage.read": {
        "aws": r"s3:(GetObject|CopyObject|REST\.GET\.OBJECT)$", "azure": r"storage:(GetBlob|CopyBlob)$",
        "gcp": r"storage:storage\.objects\.get$", "oci": r".*:(GetObject|CopyObject)$", "alibaba": r"Oss:(GetObject|CopyObject)$",
        "ibm": r".*cloud-object-storage\.object\.(read|copy)$"},
    "backup.delete": {
        "aws": r"backup:Delete(BackupVault|RecoveryPoint|BackupPlan)$|ec2:DeregisterImage$",
        "azure": r"MICROSOFT\.RECOVERYSERVICES:.*(VAULTS|PROTECTEDITEMS|BACKUPPOLICIES)/DELETE$|MICROSOFT\.COMPUTE:.*RESTOREPOINTCOLLECTIONS/DELETE$",
        "gcp": r"backupdr:.*Delete\w+$|gkebackup:.*Delete\w+$", "oci": r".*:Delete(VolumeBackup|BootVolumeBackup|Backup|VolumeGroupBackup)$",
        "alibaba": r"(Hbr|Ecs):Delete(BackupPlan|Vault|AutoSnapshotPolicy|Snapshot)$", "ibm": r".*backup[\w.-]*\.delete$"},
    "secret.read": {
        "aws": r"secretsmanager:(GetSecretValue|BatchGetSecretValue)$|ssm:GetParameters?(ByPath)?$",
        "azure": r"keyvault:(SecretGet|SecretList|KeyGet|CertificateGet|SecretBackup|KeyBackup)$|MICROSOFT\.STORAGE:.*LISTKEYS/ACTION$",
        "gcp": r"secretmanager:.*AccessSecretVersion$", "oci": r".*:GetSecretBundle(ByName)?$", "alibaba": r"Kms:GetSecretValue$",
        "ibm": r".*secrets-manager\.secret[\w-]*\.(read|get)$", "kubernetes": r"kubernetes:(get|list|watch):secrets$"},
    "encryption_key.delete": {
        "aws": r"kms:(ScheduleKeyDeletion|DisableKey|DeleteImportedKeyMaterial|PutKeyPolicy)$",
        "azure": r"keyvault:(KeyDelete|KeyPurge|VaultDelete|SecretDelete|SecretPurge)$|MICROSOFT\.KEYVAULT:.*VAULTS/DELETE$",
        "gcp": r"cloudkms:.*(DestroyCryptoKeyVersion|UpdateCryptoKeyVersion)$", "oci": r".*:(ScheduleKeyDeletion|ScheduleVaultDeletion|DisableKey)$",
        "alibaba": r"Kms:(ScheduleKeyDeletion|DisableKey)$", "ibm": r".*kms\.secrets\.delete$"},
    # machines and code
    "vm.create": {
        "aws": r"ec2:(RunInstances|RequestSpotInstances|CreateFleet|CreateLaunchTemplate)$", "azure": r"MICROSOFT\.COMPUTE:.*VIRTUALMACHINES/WRITE$",
        "gcp": r"compute:.*instances\.(insert|bulkInsert)$", "oci": r".*:LaunchInstance$", "alibaba": r"Ecs:(RunInstances|CreateInstance)$",
        "ibm": r".*is\.instance\.instance\.create$"},
    "vm.delete": {
        "aws": r"ec2:(TerminateInstances|StopInstances)$", "azure": r"MICROSOFT\.COMPUTE:.*VIRTUALMACHINES/(DELETE|DEALLOCATE/ACTION|POWEROFF/ACTION)$",
        "gcp": r"compute:.*instances\.(delete|stop)$", "oci": r".*:TerminateInstance$", "alibaba": r"Ecs:(DeleteInstances?|StopInstances?)$",
        "ibm": r".*is\.instance\.instance\.(delete|stop)$"},
    "vm.modify": {
        "aws": r"ec2:(ModifyInstanceAttribute|ModifyInstanceMetadataOptions|AssociateIamInstanceProfile|ReplaceIamInstanceProfileAssociation|"
               r"AttachVolume|ReplaceRootVolume)$", "azure": r"MICROSOFT\.COMPUTE:.*(VIRTUALMACHINES/EXTENSIONS|DISKS|VIRTUALMACHINESCALESETS)/WRITE$",
        "gcp": r"compute:.*instances\.(setServiceAccount|setMachineType|attachDisk|setIamPolicy|update)$",
        "oci": r".*:(UpdateInstance|AttachVolume|InstanceAction)$", "alibaba": r"Ecs:(ModifyInstanceAttribute|AttachDisk|AttachInstanceRamRole|ReplaceSystemDisk)$",
        "ibm": r".*is\.instance[\w.-]*\.(update|attach)$"},
    "vm.revert": {"aws": r"ec2:(CreateReplaceRootVolumeTask|RestoreSnapshotFromRecycleBin)$", "azure": r"MICROSOFT\.RECOVERYSERVICES:.*RESTORE/ACTION$",
                  "gcp": r"compute:.*instances\.(resetWithSnapshot|reset)$", "alibaba": r"Ecs:(ResetDisk|ResetDisks|ReInitDisk)$",
                  "oci": r".*:(RestoreVolumeFromBackup|CreateBootVolume)$"},
    "snapshot.create": {
        "aws": r"ec2:(CreateSnapshots?|CreateImage|CopySnapshot)$|rds:(CreateDBSnapshot|CreateDBClusterSnapshot|StartExportTask)$",
        "azure": r"MICROSOFT\.COMPUTE:.*(SNAPSHOTS|IMAGES)/WRITE$|MICROSOFT\.COMPUTE:.*(SNAPSHOTS|DISKS)/BEGINGETACCESS/ACTION$",
        "gcp": r"compute:.*(disks\.createSnapshot|snapshots\.insert|images\.insert|machineImages\.insert)$|cloudsql:cloudsql\.instances\.export$",
        "oci": r".*:(CreateVolumeBackup|CreateBootVolumeBackup|CreateImage|ExportImage)$",
        "alibaba": r"Ecs:(CreateSnapshot|CreateImage|ExportImage|ExportSnapshot)$", "ibm": r".*is\.(snapshot|image)\.\w+\.create$"},
    "snapshot.share": {
        "aws": r"ec2:(ModifySnapshotAttribute|ModifyImageAttribute)$|rds:ModifyDB(Cluster)?SnapshotAttribute$|ecr:SetRepositoryPolicy$",
        "gcp": r"compute:.*(images|snapshots|machineImages)\.setIamPolicy$", "alibaba": r"Ecs:(ModifyImageSharePermission|ModifySnapshotAttribute)$",
        "azure": r"MICROSOFT\.COMPUTE:.*GALLERIES/SHARE/ACTION$"},
    "vm.command": {
        "aws": r"ssm:(SendCommand|StartAutomationExecution|CreateAssociation)$",
        "azure": r"MICROSOFT\.COMPUTE:.*(RUNCOMMAND/ACTION|RUNCOMMANDS/WRITE)$|MICROSOFT\.AUTOMATION:.*(RUNBOOKS|JOBS|WEBHOOKS)[\w/]*/WRITE$",
        "gcp": r"osconfig:.*(ExecutePatchJob|CreateOSPolicyAssignment)$", "oci": r".*:CreateInstanceAgentCommand$",
        "alibaba": r"Ecs:(RunCommand|InvokeCommand|CreateCommand)$"},
    "vm.console": {
        "aws": r"ssm:(StartSession|ResumeSession)$|ec2-instance-connect:(SendSSHPublicKey|SendSerialConsoleSSHPublicKey|OpenTunnel)$|"
               r"ec2:(EnableSerialConsoleAccess|GetPasswordData)$",
        "azure": r"MICROSOFT\.(SERIALCONSOLE|COMPUTE):.*(SERIALPORTS/CONNECT/ACTION|RETRIEVEBOOTDIAGNOSTICSDATA/ACTION)$|"
                 r"MICROSOFT\.NETWORK:.*BASTIONHOSTS/\w+/ACTION$",
        "gcp": r"compute:.*(instances\.setMetadata|projects\.setCommonInstanceMetadata)$|oslogin:.*ImportSshPublicKey$|iap:AuthorizeUser$",
        "oci": r".*:(CreateInstanceConsoleConnection|CreateSession)$", "alibaba": r"Ecs(-workbench)?:(StartTerminalSession|DescribeInstanceVncUrl|LoginInstance)$",
        "ibm": r".*is\.instance\.console\.\w+$"},
    "function.create": {
        "aws": r"lambda:(CreateFunction\w*|UpdateFunctionCode\w*|CreateFunctionUrlConfig|PublishLayerVersion\w*)$|"
               r"states:CreateStateMachine$", "azure": r"MICROSOFT\.WEB:.*SITES/(FUNCTIONS/WRITE|WRITE|PUBLISH/ACTION)$|MICROSOFT\.LOGIC:.*WORKFLOWS/WRITE$",
        "gcp": r"cloudfunctions:.*(CreateFunction|UpdateFunction)$|run:.*(CreateService|ReplaceService|UpdateService)$|"
               r"workflows:.*CreateWorkflow$", "oci": r".*:(CreateFunction|UpdateFunction|CreateApplication)$",
        "alibaba": r"(Fc|Fc-open):(CreateFunction|UpdateFunction)$", "ibm": r".*(functions|codeengine)[\w.-]*\.(create|update)$",
        "m365": r".*:(CreateFlow|EditFlow|New-AppFlow|CreatePowerApp)$"},
    "function.trigger": {
        "aws": r"lambda:(AddPermission\w*|CreateEventSourceMapping\w*)$|events:(PutRule|PutTargets)$|scheduler:CreateSchedule$",
        "azure": r"MICROSOFT\.EVENTGRID:.*EVENTSUBSCRIPTIONS/WRITE$", "gcp": r"cloudscheduler:.*CreateJob$|eventarc:.*CreateTrigger$",
        "oci": r".*:(CreateRule|CreateSchedule)$", "alibaba": r"(Fc|Fc-open):CreateTrigger$"},
    "container.deploy": {
        "aws": r"ecs:(RegisterTaskDefinition|RunTask|CreateService|StartTask)$|ecr:PutImage$",
        "azure": r"MICROSOFT\.CONTAINERINSTANCE:.*CONTAINERGROUPS/WRITE$|MICROSOFT\.APP:.*CONTAINERAPPS/WRITE$",
        "kubernetes": r"kubernetes:create:(pods|deployments|daemonsets|replicasets|statefulsets|jobs|cronjobs)$",
        "gcp": _K + r"(pods|deployments|daemonsets|jobs|cronjobs)\.create$", "oci": r".*:CreateContainerInstance$",
        "alibaba": r"Eci:CreateContainerGroup$|Cs:\w*Create\w*$"},
    "container.exec": {"aws": r"ecs:ExecuteCommand$", "kubernetes": r"kubernetes:(create|get):pods/(exec|attach)$",
                       "azure": r"MICROSOFT\.CONTAINERINSTANCE:.*CONTAINERS/EXEC/ACTION$", "gcp": _K + r"pods\.exec\.create$",
                       "alibaba": r"Eci:ExecContainerCommand$"},
    "cluster.access": {
        "aws": r"eks:(CreateAccessEntry|AssociateAccessPolicy|UpdateClusterConfig)$",
        "azure": r"MICROSOFT\.CONTAINERSERVICE:.*(LISTCLUSTERADMINCREDENTIAL|RUNCOMMAND)/ACTION$",
        "gcp": r"container:.*(SetMasterAuth|UpdateCluster)$", "alibaba": r"Cs:(DescribeClusterUserKubeconfig|GrantPermissions)$",
        "oci": r".*:CreateKubeconfig$"},
    # structure of the account
    "org.change": {
        "aws": r"organizations:(LeaveOrganization|CreateAccount|MoveAccount|InviteAccountToOrganization|AcceptHandshake|"
               r"DetachPolicy|DeletePolicy|UpdatePolicy|DisablePolicyType|RemoveAccountFromOrganization)$",
        "azure": r"MICROSOFT\.(SUBSCRIPTION|MANAGEMENT|BILLING):.*(WRITE|DELETE|ACTION)$|MICROSOFT\.RESOURCES:.*SUBSCRIPTIONS/WRITE$|"
                 r":Change directory of subscription$",
        "gcp": r"cloudresourcemanager:.*(CreateProject|MoveProject|DeleteProject|MoveFolder|CreateFolder)$|orgpolicy:.*(Update|Delete|Create)Policy$|"
               r"cloudresourcemanager:.*(SetOrgPolicy|ClearOrgPolicy)\w*$",
        "oci": r".*:(MoveCompartment|CreateChildTenancy|DeleteCompartment|DeleteQuota)$",
        "alibaba": r"Resource(Manager|directory\w*):(RemoveCloudAccount|InviteAccountToResourceDirectory|MoveAccount|DetachControlPolicy|"
                   r"DisableControlPolicy|CreateResourceAccount)$", "ibm": r".*(enterprise|account)[\w-]*\.(account|account-group)\.(import|move|create)$",
        "github": r"github:(org\.(transfer|remove_billing_manager)|repo\.(transfer|access))$"},
    "region.enable": {"aws": r"account:EnableRegion$|ec2:ModifyAvailabilityZoneGroup$", "oci": r".*:CreateRegionSubscription$",
                      "azure": r"MICROSOFT\.(FEATURES|RESOURCES):.*REGISTER/ACTION$"},
    "quota.increase": {"aws": r"servicequotas:(RequestServiceQuotaIncrease|PutServiceQuotaIncreaseRequestIntoTemplate)$",
                       "azure": r"MICROSOFT\.(QUOTA|CAPACITY|SUPPORT):.*(QUOTAS|SERVICELIMITS|SUPPORTTICKETS)/WRITE$",
                       "gcp": r"(serviceusage|cloudquotas):.*(CreateConsumerOverride|UpdateConsumerQuotaLimit|CreateQuotaPreference|UpdateQuotaPreference)$",
                       "alibaba": r"Quotas:CreateQuotaApplication$", "oci": r".*:CreateIncident$"},
    "contact.change": {"aws": r"account:(PutAlternateContact|DeleteAlternateContact|PutContactInformation|StartPrimaryEmailUpdate)$",
                       "gcp": r"essentialcontacts:.*(Update|Delete)Contact$"},
    # paid services that get abused
    "ai.invoke": {"aws": r"bedrock(-runtime)?:(InvokeModel\w*|Converse\w*|PutFoundationModelEntitlement|CreateFoundationModelAgreement)$",
                  "gcp": r"aiplatform:.*(GenerateContent|Predict|StreamGenerateContent|RawPredict)$",
                  "azure": r"MICROSOFT\.COGNITIVESERVICES:.*(DEPLOYMENTS|ACCOUNTS)/WRITE$|MICROSOFT\.COGNITIVESERVICES:.*LISTKEYS/ACTION$",
                  "alibaba": r"(Bailian|Pai\w*):\w*(Create|Invoke)\w*$"},
    "message.send": {"aws": r"ses:(UpdateAccountSendingEnabled|PutAccountDetails|VerifyEmailIdentity|VerifyDomainIdentity|CreateEmailIdentity|"
                            r"PutAccountSendingAttributes)$|sns:(SetSMSAttributes|CreateSMSSandboxPhoneNumber|Publish)$|"
                            r"(pinpoint|sms-voice):\w*(SpendLimit|PhoneNumber|SendTextMessage)\w*$",
                     "azure": r"MICROSOFT\.COMMUNICATION:.*WRITE$", "alibaba": r"(Dysmsapi|Dm):(AddSmsSign|AddSmsTemplate|SendSms|SendBatchSms)$",
                     "oci": r".*:(CreateSender|CreateEmailDomain)$"},
    # mail and files in office suites
    "mail.rule": {"m365": r"Exchange:(New|Set|Enable)-InboxRule$|Exchange:UpdateInboxRules$", "gcp": r"gmail:\w*filter\w*$|admin:\w*GMAIL\w*SETTING\w*$"},
    "mail.forward": {"m365": r"Exchange:(Set-Mailbox|Set-RemoteDomain|New-TransportRule|Set-TransportRule)$",
                     "gcp": r"(login|user_accounts):email_forwarding_out_of_domain$"},
    "mail.delegate": {"m365": r"Exchange:(Add-MailboxPermission|Add-RecipientPermission|Add-MailboxFolderPermission|Set-MailboxFolderPermission|"
                              r"AddFolderPermissions|UpdateFolderPermissions)$", "gcp": r"admin:\w*(DELEGATED|MAIL_MONITOR)\w*$"},
    "mail.read": {"m365": r"Exchange:(MailItemsAccessed|MailboxLogin|SearchQueryInitiatedExchange)$"},
    "mail.delete": {"m365": r"Exchange:(HardDelete|SoftDelete|MoveToDeletedItems|Remove-MailboxExportRequest|New-ComplianceSearchAction)$"},
    "mail.export": {"m365": r".*:(New-MailboxExportRequest|New-ComplianceSearchAction|ViewedSearchExported|SearchExported|CaseAdded)$",
                    "gcp": r"(vault|admin|takeout):.*(export|EMAIL_MONITOR|DATA_EXPORT|TAKEOUT)\w*$"},
    "file.share": {"m365": r"(SharePoint|OneDrive):(AnonymousLinkCreated|SharingSet|SharingInvitationCreated|AddedToSecureLink|CompanyLinkCreated)$",
                   "gcp": r"drive:(change_user_access|change_document_visibility|change_document_access_scope)$"},
    "file.download": {"m365": r"(SharePoint|OneDrive):(FileDownloaded|FileSyncDownloadedFull|FileAccessed\w*)$", "gcp": r"drive:(download|export)$",
                      "github": r"github:(git\.clone|repo\.download_zip|org\.audit_log_export)$",
                      "bitbucket": r"bitbucket:Data pipeline: .*$"},
    "chat.read": {"m365": r"MicrosoftTeams:(MessagesListed|MessageRead|ChatRetrieved|MessagesExported|TeamsSessionStarted)$"},
    "pipeline.change": {
        "aws": r"codebuild:(CreateProject|UpdateProject|StartBuild)$|codepipeline:(UpdatePipeline|CreatePipeline)$",
        "github": r"github:(workflows\.\w+|environment\.\w+|org\.(register_self_hosted_runner|self_hosted_runner_updated|"
                  r"update_actions_settings|runner_group_created)|repo\.(register_self_hosted_runner|update_actions_settings|"
                  r"actions_enabled|create_actions_secret|update_actions_secret)|org\.\w*actions_secret)$",
        "gcp": r"cloudbuild:.*(CreateBuild|CreateBuildTrigger|UpdateBuildTrigger|RunBuildTrigger)$",
        "bitbucket": r"bitbucket:.*(hook|Hook|SSH key|access key).*$"},
    "directory.read": {
        "aws": r"iam:(ListUsers|ListGroups|ListRoles|GetAccountAuthorizationDetails|ListAttached\w+|ListGroupsForUser|GetGroup|ListPolicies|"
               r"ListAccessKeys|GetAccountSummary|GetCredentialReport)$|sts:(GetCallerIdentity|GetAccessKeyInfo)$",
        "gcp": r"iam:.*(ListServiceAccounts|ListRoles|ListServiceAccountKeys)$|cloudidentity:.*(List|Search)\w+$",
        "alibaba": r"(Ram|Ims):(ListUsers|ListGroups|ListRoles|ListPolicies\w*|ListAccessKeys)$|Sts:GetCallerIdentity$",
        "oci": r".*:(ListUsers|ListGroups|ListPolicies|ListUserGroupMemberships|ListDynamicGroups)$",
        "ibm": r".*iam-(identity|groups|access-management)[\w.-]*\.list$",
        "azure": r":Bulk download users - finished \(bulk\)$|:Download (users|groups|group members)[\w -]*$"},
    "resource.read": {
        "aws": r"(ec2|rds|lambda|ecs|eks|elasticache|redshift|cloudformation|resource-explorer-2|tag|config|organizations|ce|support):"
               r"(Describe|List|Get|Search|Select)\w+$",
        "gcp": r"(compute|cloudasset|container|cloudfunctions|serviceusage|cloudresourcemanager):.*(\.list|\.aggregatedList|List\w+|Search\w+)$",
        "alibaba": r"(Ecs|Rds|Vpc|Slb|Cs|ResourceCenter):(Describe|List|Search)\w+$", "oci": r".*:(List|Search)(Instances|Vcns|Volumes|Compartments|Resources)$",
        "ibm": r".*(resource-controller|is)[\w.-]*\.list$"},
    "log.read": {"aws": r"logs:(FilterLogEvents|GetLogEvents|StartQuery|GetQueryResults)$|cloudtrail:LookupEvents$",
                 "gcp": r"logging:.*(ListLogEntries|ListLogs)$", "oci": r".*:SearchLogs$", "alibaba": r"Sls:GetLogs$|Actiontrail:LookupEvents$",
                 "azure": r"MICROSOFT\.OPERATIONALINSIGHTS:.*QUERY/READ$"},
}
_PUBLIC = re.compile(r'0\.0\.0\.0/0|"::/0"|allUsers|allAuthenticatedUsers|groups/global/(?:AllUsers|AuthenticatedUsers)|'
                     r'"?public-read(?:-write)?"?|"(?:publicAccess(?:Type)?|PublicAccess)"\s*:\s*"(?:Object|Container|Blob|blob|container)\w*"|'
                     r'"allowBlobPublicAccess"\s*:\s*"?true|"sourceAddressPrefix"\s*:\s*"(?:\*|Internet|0\.0\.0\.0/0)"|'
                     r'"Principal"\s*:\s*(?:\{\s*"AWS"\s*:\s*)?\[?\s*"\*"|\\"Principal\\"\s*:\s*(?:\{\s*\\"AWS\\"\s*:\s*)?\[?\s*\\"\*\\"|'
                     r'AnonymousLinkCreated|"(?:BlockPublicAcls|BlockPublicPolicy|RestrictPublicBuckets)"\s*:\s*false')
_ADMIN = re.compile(r"AdministratorAccess|IAMFullAccess|PowerUserAccess|AliyunRAMFullAccess|roles/(?:owner|editor|iam\.securityAdmin|"
                    r"resourcemanager\.organizationAdmin|iam\.serviceAccountTokenCreator)|8e3af657-a8ff-443c-a75c-2fe8c4bcb635|"
                    r"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9|b24988ac-6180-42a0-ab88-20f7382dd24c|Global Administrator|"
                    r"Company Administrator|Privileged Role Administrator|manage all-resources|iam::::role:Administrator|"
                    r"cluster-admin|Organization Management|SUPER_ADMIN|Super administrator|"
                    r'\\?"Action\\?"\s*:\s*\[?\s*\\?"\*\\?"')
_AZURE_NS = re.compile(r"^(MICROSOFT\.\w+)/", re.I)


@lru_cache(maxsize=16)
def _table(product: str) -> list[tuple[str, re.Pattern[str]]]:
    return [(name, re.compile(vendors[product], re.I)) for name, vendors in ACTIONS.items() if product in vendors]


def action_key(product: str, provider: str, action: str) -> str:
    """``<service>:<action>``, the text the patterns are written for."""
    if product == "aws":
        return f"{provider.split('.')[0]}:{action.split('20')[0] if provider.startswith('lambda') else action}"
    if product == "azure":
        m = _AZURE_NS.match(action)
        return f"{m[1]}:{action}" if m else f"{provider if provider in ('keyvault', 'storage') else ''}:{action}"
    if product == "gcp":
        return action if action.startswith("io.k8s.") else f"{provider.split('.')[0]}:{action}"
    if product == "kubernetes":
        return f"kubernetes:{action}"
    if product == "ibm":
        return action
    return f"{provider or product}:{action}"


@lru_cache(maxsize=20_000)
def name_for(product: str, provider: str, action: str) -> str | None:
    key = action_key(product, provider, action)
    return next((name for name, rx in _table(product) if rx.match(key)), None)


def tag_cloud_action(ev: dict[str, Any]) -> None:
    """Adds ``ala.cloud_action`` and marks changes that open something to everyone or hand out full rights."""
    product = get(ev, "ala.product")
    if product not in CLOUD_PRODUCTS:
        return
    action = get(ev, "event.action")
    if not isinstance(action, str) or not action:
        return
    provider = get(ev, "event.provider") or (get(ev, "ala.service") if product == "azure" else "") or ""
    name = name_for(product, str(provider)[:200], action[:300])
    if name is None:
        return
    set_path(ev, "ala.cloud_action", name)
    if name in ("firewall.change", "storage.policy", "snapshot.share", "role.grant", "file.share", "function.trigger",
                "function.create", "role.create"):
        from ..util.jsonutil import dumps
        text = dumps(get(ev, "ala.native") or {})
        if _PUBLIC.search(text) or _PUBLIC.search(action):
            set_path(ev, "ala.cloud_public", True)
        if _ADMIN.search(text):
            set_path(ev, "ala.cloud_admin", True)
