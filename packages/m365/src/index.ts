export {
  ConfigError,
  certificateCredential,
  hasM365Config,
  isGuid,
  loadM365Config,
  secretCredential,
  type CertificateCredential,
  type Credential,
  type M365Config,
  type SecretCredential,
} from "./credentials.ts";
export {
  GLOBAL_ADMINISTRATOR_ROLE,
  GraphClient,
  GraphError,
  LOGIN_ORIGIN,
  PRIVILEGED_ROLE_TEMPLATES,
  adminConsentUrl,
  signInUrl,
  type CallOptions,
  type DirectoryUser,
  type FetchLike,
  type FetchResponse,
  type GraphClientOptions,
  type IntuneDevice,
  type Organization,
  type SignInProof,
} from "./graph.ts";
export { SignInError, newPkce, type SignInRefusal } from "./oidc.ts";
export {
  NOT_SUPPORTED_DETAIL,
  SUPPORTED_ACCOUNT_ACTIONS,
  describeGraphError,
  executeAccountAction,
  isSupportedAccountAction,
  type ActionOutcome,
  type SupportedAccountAction,
} from "./actions.ts";
