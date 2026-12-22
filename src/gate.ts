import { sha256Hex } from "./hash";
import type {
  ClientLeaseDirective,
  LocalIdHint,
  TemplatePolicyDirective,
} from "./protocol";
import { hasLeaseDisqualifyingHeaders } from "./redact";

export interface LocalNormalizedPath {
  readonly anomalous: boolean;
  readonly host: string;
  readonly path: string;
  readonly template: string;
  readonly objectIds: readonly string[];
  readonly hasBoundaryId: boolean;
}

export interface BodyScreenResult {
  readonly clean: boolean;
  readonly bodyIds: readonly string[];
  readonly hasBoundaryId: boolean;
  readonly hadProseMatch?: boolean | undefined;
}

export interface StoredClientLease {
  readonly expiresAt: number;
  remainingHits: number;
  readonly peerIp: string;
}

export interface StoredTemplatePolicy {
  readonly policy: TemplatePolicyDirective;
  readonly expiresAt: number;
}

const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const embeddedUuidRe = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
const hexIdRe = /^[0-9a-f]{16,}$/i;
const hexSweepCandidateRe =
  /^([a-z0-9_-]{1,16}[-_])?([0-9a-f]{16,24})([-_][a-z0-9_-]{1,12})?$/;
const numericIdRe = /^-?\d+$/;
const prefixedIdRe =
  /^(?:usr|user|org|tenant|inv|invoice|proj|project|doc|file|job|exp|ord|order|pay|tok|key|sess|acct|cust|sub|team|ws|wh|thr|thread|item|rec|msg|tkt)_[a-z0-9-]{2,64}$/i;
const prefixedHighEntropyRe = /^[a-z][a-z0-9]{1,15}_([a-z0-9_-]{10,64})$/i;
const dateSegmentRe = /^\d{4}-\d{2}-\d{2}$/;
const calendarYearRe = /^(?:199\d|20\d{2})$/;
const mediaContainerSegRe =
  /^(?:objects?|files?|uploads?|downloads?|media|attachments?|blobs?|storage|audio|video|speech|voice|recordings?|tracks?|assets?|static|chunks?|(?:[a-z0-9-]+-)?(?:avatars?|photos?|pictures?|portraits?|images?|icons?|banners?|logos?|covers?|thumbs?|thumbnails?))$/i;
const templateFileExtRe =
  /\.(png|jpe?g|jfif|pjpeg|pjp|webp|gif|svg|ico|avif|heic|heif|bmp|tiff?|apng|woff2?|ttf|otf|eot|pdf|docx?|xlsx?|pptx?|csv|txt|mp4|webm|mov|m4v|mp3|m4a|wav|ogg|ogv|oga|opus|aac|flac|zip)$/i;
const dynamicArtifactExtRe =
  /\.(json|xml|txt|md|csv|pdf|png|jpe?g|jfif|pjpeg|pjp|webp|gif|svg|ico|avif|heic|heif|bmp|tiff?|apng|woff2?|ttf|otf|eot|docx?|xlsx?|pptx?|mp4|webm|mov|m4v|mp3|m4a|wav|ogg|ogv|oga|opus|aac|flac|zip)$/i;
const dynamicWebAssetExtRe =
  /\.(html?|css|scss|sass|less|m?c?js|jsx|tsx?)$/i;
const colonHexEntityIdRe =
  /^[a-z][a-z0-9_-]{0,15}:(?:0x)?[0-9a-f]{8,}(?::(?:0x)?[0-9a-f]{8,})*$/i;
const referralCodeParentSegRe =
  /^(?:r|ref|referral|referrals|invite|invites|redeem)$/i;
const shortAlnumCodeRe =
  /^(?=[A-Z0-9]{5,12}$)(?=.*[A-Z])(?=.*\d)[A-Z0-9]+$/;
const invisibleFormatCharRe =
  /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/;
const invisibleFormatCharGlobalRe =
  /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+/g;
const trailingProbeNoiseRe = /[\s.]+$/;
const ntfsAdsSuffixRe = /::\$data$/i;
const sensitiveDynamicLeafExtRe =
  /\.(?:php[3457s]?|phtml|phar|asp|aspx|ashx|jsp|jspx|cgi|pl|env|sql|bak|bkp|backup|old|orig|save|tmp|swp|swo|dist|key|pem|p12|pfx|ppk|kdbx|jks|keystore|htpasswd|htaccess|config|conf|cfg|ini|ya?ml|toml|log|sh|bash|zsh|exe|dll|bat|ps1|map|sqlite3?|db|dump|tar|tgz|gz|bz2|xz|7z|rar|dat|plist)(?:$|[^a-z0-9])/i;
const safeDynamicLeafExtRe = /\.([a-z][a-z0-9]{1,9})$/i;
const sensitiveLeafNameRe =
  /^(?:(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|passwd|shadow|local_settings)(?:$|[^a-z0-9])|(?:production|settings|config|secrets?)(?:$|[^a-z0-9_-]))/i;
const userTitleLeafRe = /[\s:()[\]—–]|[^\x20-\x7e]/;

function trimTrailingProbeChars(path: string): string {
  let out = invisibleFormatCharRe.test(path)
    ? path.replace(invisibleFormatCharGlobalRe, "")
    : path;
  out = out.replace(trailingProbeNoiseRe, "");
  if (ntfsAdsSuffixRe.test(out)) {
    out = out.replace(ntfsAdsSuffixRe, "").replace(trailingProbeNoiseRe, "");
  }
  return out || "/";
}
const embeddedHexHashRe = /(?:^|[^0-9a-f])[0-9a-f]{16,}(?:[^0-9a-f]|$)/i;

// Paths that must always reach Lookout Edge and never match a local template lease.
const nonLeaseablePathRe =
  /(?:^|\/)(?:\.env(?:\.|$)|\.git(?:\/|$)|\.github(?:\/|$)|\.gitlab(?:-ci\.ya?ml$|\/|$)|\.circleci(?:\/|$)|\.travis\.ya?ml$|\.svn(?:\/|$)|\.hg(?:\/|$)|\.vscode(?:\/|$)|\.idea(?:\/|$)|\.aws(?:\/|$)|\.config\/gcloud(?:\/|$)|application_default_credentials\.json$|\.dev\.vars(?:\.|$)|\.composer\/auth\.json$|\.ssh(?:\/|$)|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.(?:pub|pem|ppk|key))?(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|\.kube(?:\/|$)|\.npmrc$|\.ds_store$|\.(?:bash|zsh|sh|ash|mysql|psql)_history$|\.(?:credentials|ftpconfig|remote-sync\.json|gem\/credentials|configuration\.php)$|(?:sftp|ssh)-config\.json$|(?:(?:app|config)\/)?parameters\.ya?ml(?:\.dist)?$|(?:master|server|private|priv|privkey|ssl|tls|cert|domain|ca|root[-_]?ca|root|jwt|signing|secret|client|host|localhost|nginx|apache|httpd|rsa|ecdsa|ed25519|key)(?:[-_.]?key)?\.key(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|(?:privkey|private|server|key|(?:private|priv|server|ssl|tls|cert|domain|ca|root|jwt|signing|secret|client|host|nginx|apache|httpd|rsa|ecdsa|ed25519)[-_.]?key)\.pem(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|(?:config\/)?credentials\.ya?ml\.enc$|user_secrets\.ya?ml$|config\.env$|env\.json$|composer\.(?:json|lock)(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|[a-z0-9_-]+\.(?:config|conf)(?:\.(?:prod|production|dev|development|staging|stage|local|base|common|server|client|ssr|test|e2e|unit|ci))?\.c?m?[jt]s(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|(?:grunt|gulp)file(?:\.(?:babel|prod|production|dev|development|local))?\.c?m?[jt]s(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|gatsby-config(?:\.(?:prod|production|dev|development|staging|stage|local|base|common|server|client|ssr))?\.c?m?[jt]s(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|knexfile(?:\.(?:prod|production|dev|development|staging|stage|local))?\.c?m?[jt]s(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|ormconfig(?:\.(?:prod|production|dev|development|staging|stage|local))?\.(?:c?m?[jt]s|json)(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|wp-config\.php|wp-plain\.php$|(?:get)?phpinfo\.php|web\.config$|server-status|actuator(?:\/|$)|_profiler(?:\/|$)|_ignition(?:\/|$)|(?:storage\/)?logs\/laravel\.log$|debug\.log(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist|gz|zip|txt|\d+)|~)?$|error_log(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist|gz|zip|txt|\d+)|~)?$|(?:php[-_]?)?errors?\.log(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist|gz|zip|txt|\d+)|~)?$|(?:npm|yarn|pnpm)[-_](?:debug|error)\.log(?:\.\d+)?$|wp-content\/(?:(?:[^/]+\/)*(?:wphb-logs|wc-logs|debug-logs?|error-logs?|logs)\/.+\.log(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist|gz|zip|txt|\d+)|~)?|tmp\/.+\.(?:sql(?:\.(?:gz|bz2|xz|zip|bak|bkp|old|orig|save|tmp|7z|rar))?|log|bak|zip|tar\.gz|tgz)|uploads\/(?:[^/]+\/)*settings[-_]backup\.json|(?:updraft|ai1wm-backups|backups?-dup-(?:lite|pro)|backwpup-[^/]+)\/.+|(?:plugins|themes|mu-plugins)\/(?:[^/]+\/)+(?:readme|changelog|license)\.txt)$|__debug__(?:\/|$)|alfa_data(?:\/|$)|alfacgiapi(?:\/|$)|graphql(?:\/|$)|mcp(?:\/|$)|admin(?:\/|$)|debug(?:\/|$)|internal(?:\/|$)|exports?(?:\/|$|\.[a-z0-9]+$)|webhooks?(?:\/|$)|auth\/sign-in\/anonymous(?:\/|$)|openapi\.(?:json|ya?ml)|swagger(?:\.json|-ui)|api-docs(?:\/|$))|^\/(?:(?:bun\.lockb?|go\.sum|gemfile\.lock|pipfile\.lock|pnpm-lock\.yaml|yarn\.lock|package-lock\.json|poetry\.lock|cargo\.lock)(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|node_modules(?:\/|$))|(?:^|\/)(?:(?:(?:my|mysql|pg|pgsql|postgres|mongo|ms|sql|db|database|prod|staging|live|site|web|www|app|full)[-_.]?)(?:backup|backups|dump|db|database)|(?:backup|dump|db|database|mysqldump|pgdump)[-_.]?(?:backup|dump|db|database|sql|prod|staging|live|dev|full|site|web|all|\d{2,8}(?:[-_]\d{2,4}){0,2})|backup|dump|db|database|prod|staging|config|wwwroot|web|www|htdocs|public_html)\.(?:sql(?:\.(?:gz|bz2|xz|zip|bak|bkp|old|orig|save|tmp|7z|rar))?|bak|dump|tar(?:\.(?:gz|bz2|xz))?|tgz|zip)$|\.(?:map|php[3457]?|phtml|phar|php\.suspected|sql(?:\.(?:gz|bz2|xz|zip|bak|bkp|old|orig|save|tmp|7z|rar))?|bak|jsp|aspx?|(?:p12|pfx|pkcs12|jks|keystore|ppk|kdbx)(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?)$/i;

// Strictly unambiguous secret-file and path-traversal probes that have zero
// legitimate public traffic. Used to prevent timeout bursts from poisoning the
// isolate circuit breaker and to fail closed when enforce mode is confirmed.
const rawTraversalOrNullRe =
  /(?:^|[/\\])\.\.(?:[/\\;]|$)|%(?:00|2500)|%2e%2e|%252e|\x00/i;
const unambiguousSecretPathRe =
  /(?:^|\/)(?:\.(?:git|svn|hg)(?:\/|$)|\.env(?:\.[a-z0-9_-]+)?$|\.aws\/credentials$|\.config\/gcloud(?:\/|$)|application_default_credentials\.json$|\.dev\.vars(?:\.[a-z0-9_-]+)?$|\.composer\/auth\.json$|\.ssh(?:\/|$)|\.kube\/config$|\.docker\/config\.json$|\.netrc$|\.git-credentials$|\.htpasswd$|\.npmrc$|wp-config\.php(?:\.(?:bak|backup|old|orig|save|tmp|swp|dist)|~)?$|etc\/(?:passwd|shadow)$|proc\/self\/environ$)/i;

export function isUnambiguousAttackPath(rawUrl: string): boolean {
  const raw = rawPathname(rawUrl);
  if (rawTraversalOrNullRe.test(raw)) return true;
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    // Keep raw pathname on malformed percent sequences to avoid false positives.
  }
  if (/(?:^|[/\\])\.\.(?:[/\\;]|$)|\x00/.test(decoded)) return true;
  const normalized = decoded.length > 1 ? decoded.replace(/\/+$/, "") : decoded;
  const trimmedProbePath = trimTrailingProbeChars(normalized);
  return unambiguousSecretPathRe.test(trimmedProbePath);
}

// Cloudflare Worker-to-Worker subrequest synthetic peer IP (shared across all
// unrelated end-user SSR subrequests in a colo; never aggregate IP-scoped hot
// state, rate limits, error buckets, or cross-session ID ownership onto it).
const CF_WORKER_SYNTHETIC_IPV6 = "2a06:98c0:3600:0:0:0:0:103";

function canonicalizeIpv6ForSyntheticCheck(raw: string): string | undefined {
  let s = raw.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);
  if (!s.includes(":") || s.includes(".")) return undefined;
  const halves = s.split("::");
  if (halves.length > 2) return undefined;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const groups = [...left, ...new Array<string>(missing).fill("0"), ...right];
  const out: string[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
    out.push(g.replace(/^0+/, "") || "0");
  }
  return out.join(":");
}

export function isSharedSyntheticProxyIp(ip: string | undefined): boolean {
  if (!ip || !ip.includes(":")) return false;
  return canonicalizeIpv6ForSyntheticCheck(ip) === CF_WORKER_SYNTHETIC_IPV6;
}

const boundaryIdValues = new Set([
  "0",
  "-1",
  "-0",
  "999999",
  "9999999",
  "999999999",
  "2147483647",
  "2147483648",
  "00000000-0000-0000-0000-000000000000",
  "ffffffff-ffff-ffff-ffff-ffffffffffff",
]);

const sensitiveQueryNames = new Set([
  "admin",
  "is_admin",
  "isadmin",
  "debug",
  "internal",
  "bypass",
  "role",
  "roles",
  "root",
  "exec",
  "cmd",
  "command",
  "shell",
  "eval",
  "config",
  "env",
]);

const privilegedRoleValues = new Set([
  "admin",
  "superadmin",
  "superuser",
  "root",
  "owner",
  "staff",
  "system",
]);

const privilegeKeyRe =
  /^(?:role|roles|user_role|userrole|org_role|orgrole|account_role|isadmin|is_admin|admin|is_superuser|issuperuser|superuser|privilege|privileges|permission|permissions|access_level|accesslevel|is_staff|isstaff|tier_override)$/i;

const moneyOrQtyKeyRe =
  /(?:^|_)(?:price|unitprice|unit_price|amount|total|cost|fee|subtotal|discount|discountpercent|discount_percent|qty|quantity)(?:$|_)/i;

const nosqlOpKeyRe = /^\$(?:ne|gt|gte|lt|lte|regex|where|in|nin)$/i;

const uploadFilenameKeyRe = /^(?:filename|file_name|fileName)$/i;
const uploadExtScreenRe =
  /\.(?:php[3457]?|phtml|phar|jsp|jspx|aspx?|ashx|cgi|sh)(?:\.(?:jpe?g|png|gif|webp|pdf|txt)|;|\x00|%00|$)/i;

const bodyIdKeyRe =
  /^(?:id|uuid|tenant|org|account|user|owner|project|order|invoice|workspace|thread|ticket|document|file|record|target|customer|member|team|profile|billing|payment|subscription|export|webhook|report|key|token)(?:_?id|_?uuid)?$/i;
const strictNumericIdKeyRe = /^(?:id|[a-z0-9_]*_id|[a-z0-9]+Id)$/i;

const sensitiveSegmentPathRe =
  /(?:^|\/)(?:me|account|profile|settings|session|token|auth|oauth2?|login|signin|billing|admin|users?)(?:\/|$)/i;
const nextSegmentPrefetchPathRe =
  /\/__next\.[a-zA-Z0-9_@$!-]{1,128}(?:\.[a-zA-Z0-9_@$!-]{1,128}){0,24}\.txt$/;

const suspiciousOriginOrRefererRe =
  /(?:169\.254\.|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|0x7f000001|0x7f\.0\.0\.1|2130706433|0177\.0\.0\.1|017700000001|::ffff:(?:127(?:\.\d{1,3}){3}|7f00:0?1)|metadata\.google|metadata\.goog|example\.(?:com|org|net)|\.invalid(?:[:/]|$))/i;

const ssrfUrlKeyRe =
  /(?:^|_)(?:url|uri|href|src|target|endpoint|callback|redirect|webhook|fetch|proxy|host|dest|destination)(?:$|_)|(?:Url|Uri|Href|Src|Target|Endpoint|Callback|Redirect|Webhook|Fetch|Proxy|Host)$/;

const externalUrlValueRe = /^https?:\/\/(\[[0-9a-f:.]+\]|[^/?#:]+)/i;

const injectionScreenRe =
  /(?:<\s*(?:script|svg|img|iframe|object|embed|body|details|marquee|math|xi:include|xsl:stylesheet)\b|\bon(?:load|error|mouseover|mouseenter|focus|focusin|focusout|click|auxclick|toggle|pointerenter|animationstart|beforeinput|input|change|submit|cut|copy|paste)\s*=|javascript\s*:|\{\{\s*\d+\s*[*+\-/]|\$\{\s*\d+\s*[*+\-/]|<%=\s*\d+\s*[*+\-/]|__class__|__mro__|__subclasses__|__builtins__|__globals__|__init__|__proto__|child_process|java\.lang\.Runtime|(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|%252e|\x00|%00|169\.254\.|(?:169|0+251|0x0*a9)\.(?:16689662|16689666|0x0*fea9fe|0x0*feaa02|0+77524776|0+77525002)|(?:169|0+251|0x0*a9)\.(?:254|0+376|0x0*fe)\.(?:43518|43522|0x0*a9fe|0x0*aa02|0+124776|0+125002)|(?:0+251|0x0*a9)\.(?:254|0+376|0x0*fe)\.(?:(?:169|0+251|0x0*a9)\.(?:254|0+376|0x0*fe)|(?:170|0+252|0x0*aa)\.(?:2|0+2|0x0*2))|169\.(?:0+376|0x0*fe)\.(?:(?:169|0+251|0x0*a9)\.(?:254|0+376|0x0*fe)|(?:170|0+252|0x0*aa)\.(?:2|0+2|0x0*2))|(?:(?:0{1,4}:){4,5}|::)ffff:(?:0{1,4}:)?(?:169\.254\.(?:169\.254|170\.2)|a9fe:(?:a9fe|aa02))|0{0,2}64:ff9b:(?:(?:0{1,4}:){0,3}:|(?:0{1,4}:){4})(?:169\.254\.(?:169\.254|170\.2)|a9fe:(?:a9fe|aa02))|0x0*a9fe(?:a9fe|aa02)|2852039166|2852039170|0+2517752(?:4776|5002)|0x7f000001|0x7f\.0\.0\.1|2130706433|0177\.0\.0\.1|017700000001|::ffff:(?:127(?:\.\d{1,3}){3}|7f00:0?1)|metadata\.google|metadata\.goog\b|100\.100\.100\.200|kubernetes\.default\.svc|file:\/\/|gopher:\/\/|dict:\/\/|php:\/\/|phar:\/\/|expect:\/\/|'\s*(?:or|and)\s*['"\d]\s*=|union(?:\s|\/\*[^*]{0,32}\*\/|\()+?(?:all(?:\s|\/\*[^*]{0,32}\*\/|\()+)?select\b|(?:pg_sleep|waitfor\s+delay|benchmark|extractvalue|updatexml|sleep)\s*\(|\/etc\/(?:passwd|shadow|hosts)|\/proc\/self\/|win\.ini|(?:[;|`]|&&|\|\|)\s*(?:cat\s+\/|whoami\b|id\b|uname\b|sleep\s+\d+|curl\s+|wget\s+|sh\s+-c|bash\s+-)|\$\(\s*(?:id|whoami|cat\s+\/|uname\b|sleep\s+\d+|curl\s+|wget\s+)|<!doctype\b[^>]*\[|<!entity\b|rO0AB[A-Za-z0-9+/=_-]{8,}|!!python\/object|\bO:\d{1,3}:"[A-Za-z0-9_\\]{2,80}":\d{1,3}:\{|System\.(?:Windows|Diagnostics|Reflection|IO|Runtime))/i;

const hardNonProseRe =
  /(?:169\.254\.|(?:169|0+251|0x0*a9)\.(?:16689662|16689666|0x0*fea9fe|0x0*feaa02|0+77524776|0+77525002)|(?:169|0+251|0x0*a9)\.(?:254|0+376|0x0*fe)\.(?:43518|43522|0x0*a9fe|0x0*aa02|0+124776|0+125002)|(?:0+251|0x0*a9)\.(?:254|0+376|0x0*fe)\.(?:(?:169|0+251|0x0*a9)\.(?:254|0+376|0x0*fe)|(?:170|0+252|0x0*aa)\.(?:2|0+2|0x0*2))|169\.(?:0+376|0x0*fe)\.(?:(?:169|0+251|0x0*a9)\.(?:254|0+376|0x0*fe)|(?:170|0+252|0x0*aa)\.(?:2|0+2|0x0*2))|(?:(?:0{1,4}:){4,5}|::)ffff:(?:0{1,4}:)?(?:169\.254\.(?:169\.254|170\.2)|a9fe:(?:a9fe|aa02))|0{0,2}64:ff9b:(?:(?:0{1,4}:){0,3}:|(?:0{1,4}:){4})(?:169\.254\.(?:169\.254|170\.2)|a9fe:(?:a9fe|aa02))|0x0*a9fe(?:a9fe|aa02)|2852039166|2852039170|0+2517752(?:4776|5002)|metadata\.google|metadata\.goog\b|100\.100\.100\.200|kubernetes\.default\.svc|<!entity\b|<!doctype\b[^>]*\[|__proto__|rO0AB[A-Za-z0-9+/=_-]{8,}|phar:\/\/|gopher:\/\/|dict:\/\/|php:\/\/|expect:\/\/)/i;

const truncatedBodyTamperRe =
  /"(?:__proto__|prototype|\$(?:ne|gt|gte|lt|lte|regex|where|in|nin))"\s*:|"(?:isAdmin|is_admin|isSuperuser|is_superuser|isStaff|is_staff)"\s*:\s*true\b/i;

const proseFieldKeyRe =
  /^(?:content|prompts?|messages?|text|body|markdown|md|comment|description|notes?|code|snippet|document|article|post|reply|summary|bio|instructions|system_prompt|systemprompt|user_prompt|userprompt|input_text|inputtext|answer|question|transcript|utterance|excerpt|caption|feedback|conversation|turn|context|assistant|human|input|output|requests?|responses?|html|markup|rich_?text|richtext)$/i;

const structuralSnakeKeyRe =
  /(?:^|_)(?:id|url|uri|href|src|path|file|filename|host|hostname|domain|callback|redirect|endpoint|target|cmd|command|exec|shell|query|sql|filter|sort|order|table|column|model|email|username|slug|token|key|secret)(?:$|_)/i;

const structuralCamelSuffixRe =
  /(?:Id|Url|Uri|Href|Src|Path|File|Filename|Host|Hostname|Domain|Callback|Redirect|Endpoint|Target|Cmd|Command|Exec|Shell|Query|Sql|Token|Key|Secret)$/;

function isStructuralFieldKey(key: string): boolean {
  return structuralSnakeKeyRe.test(key) || structuralCamelSuffixRe.test(key);
}

function isNaturalLanguageProse(value: string, minChars = 40, minAlphaWords = 5): boolean {
  if (value.length < minChars) return false;
  const words = value.trim().split(/\s+/);
  if (words.length < minAlphaWords) return false;
  let alphaWords = 0;
  for (const word of words) {
    if (/^[a-z]{2,20}[.,!?;:'"()]*$/i.test(word)) {
      alphaWords += 1;
      if (alphaWords >= minAlphaWords) return true;
    }
  }
  return false;
}

function isBinaryMediaContentType(contentType: string): boolean {
  return (
    contentType.startsWith("audio/") ||
    contentType.startsWith("video/") ||
    contentType.startsWith("image/") ||
    contentType.includes("application/octet-stream")
  );
}

const uploadHeaders = ["content-disposition", "x-file-name", "x-filename"] as const;

function isOpaqueHighEntropySegment(seg: string): boolean {
  if (seg.length < 14 || seg.length > 96) return false;
  if (!/^[a-z0-9._-]+$/i.test(seg)) return false;
  if (templateFileExtRe.test(seg) || /\.(?:js|mjs|css|html?|json|xml|map|php|sql|bak)$/i.test(seg)) {
    return false;
  }
  const digits = (seg.match(/\d/g) ?? []).length;
  if (digits >= 3) return true;
  return seg.length >= 16 && digits >= 1 && /[A-Z]/.test(seg) && /[a-z]/.test(seg);
}

const lowEntropyUuidRe =
  /^(?:0{8}-0{4}-[0-9a-f]0{3}-[0-9a-f]0{3}-[0-9a-f]{12}|0{7}[0-9a-f]-0{4}-[0-9a-f]0{3}-[0-9a-f]0{3}-0{10}[0-9a-f]{2}|f{8}-f{4}-[0-9a-f]f{3}-[0-9a-f]f{3}-f{11}[0ef]|f{8}-f{4}-f{4}-f{4}-[0-9a-f]{12}|([0-9a-f])\1{7}-\1{4}-\1{4}-\1{4}-\1{12})$/i;
const alternatingUuidRe =
  /^([0-9a-f])(?!\1)([0-9a-f])(?:\1\2){3}-\1\2\1\2-[0-9a-f]\2\1\2-[0-9a-f]\2\1\2-(?:\1\2){6}$/i;
const rfcUuidRe =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isHighEntropyLocalId(value: string): boolean {
  if (!value) return false;
  const lower = value.toLowerCase();
  if (
    boundaryIdValues.has(lower) ||
    lower.startsWith("_lk_redacted_") ||
    lower.startsWith("_lk_signed_")
  ) {
    return false;
  }
  if (uuidRe.test(value)) {
    if (lowEntropyUuidRe.test(lower) || alternatingUuidRe.test(lower)) {
      return false;
    }
    if (!rfcUuidRe.test(lower) && new Set(lower.replace(/-/g, "")).size < 4) {
      return false;
    }
    return true;
  }
  if (/^[0-9a-f]{16,}$/.test(lower)) {
    return !/^([0-9a-f])\1+$/.test(lower) && new Set(lower).size >= 4;
  }
  const prefMatch = prefixedHighEntropyRe.exec(value);
  if (prefMatch?.[1]) {
    const suffix = prefMatch[1];
    if (
      isHighEntropyLocalId(suffix) ||
      (suffix.length >= 16 &&
        isOpaqueHighEntropySegment(suffix) &&
        new Set(suffix.toLowerCase()).size >= 6) ||
      (suffix.length >= 10 &&
        /[a-z]/i.test(suffix) &&
        (suffix.match(/\d/g) ?? []).length >= 2 &&
        new Set(suffix.toLowerCase()).size >= 6)
    ) {
      return true;
    }
  }
  return (
    value.length >= 20 &&
    isOpaqueHighEntropySegment(value) &&
    new Set(lower).size >= 6
  );
}

const wordYearSlugRe = /^[a-z]+-(?:199\d|20\d{2})$/i;

function isOpaqueParentLocalSegment(seg: string): boolean {
  if (embeddedUuidRe.test(seg)) return true;
  if (seg.length < 16 || !isOpaqueHighEntropySegment(seg)) return false;
  if (wordYearSlugRe.test(seg)) return false;
  const hyphens = (seg.match(/-/g) ?? []).length;
  if (hyphens > 1) return false;
  return new Set(seg.toLowerCase()).size >= 6;
}

function rawPathname(rawUrl: string): string {
  const match = /^https?:\/\/[^/?#]+([^?#]*)/i.exec(rawUrl);
  return match?.[1] || "/";
}

const nonEntityQueryIdSnakeRe =
  /^(?:guest|anon(?:ymous)?|experiment|variant|arm|assignment|device|install(?:ation)?|correlation|request|trace)(?:_[a-z0-9]+)*_id$|^[a-z0-9_]+_(?:assignment|experiment|variant|arm|device|install(?:ation)?|correlation|request|trace)_id$/i;
const nonEntityQueryIdCamelRe =
  /^(?:guest|anon(?:ymous)?|experiment|variant|arm|assignment|device|install(?:ation)?|correlation|request|trace)(?:[A-Z][a-zA-Z0-9]*)?Id$|^[a-z][a-zA-Z0-9]*(?:Assignment|Experiment|Variant|Arm|Device|Install(?:ation)?|Correlation|Request|Trace)Id$/;
const privateEntityQueryTermRe =
  /(?:^|_)(?:user|account|customer|org|organization|tenant|invoice|order|payment|subscription|member|owner|profile|billing|export|file|document|doc|conversation|thread|message|project|workspace|ticket|record|report)(?:$|_)|(?:User|Account|Customer|Org|Organization|Tenant|Invoice|Order|Payment|Subscription|Member|Owner|Profile|Billing|Export|File|Document|Doc|Conversation|Thread|Message|Project|Workspace|Ticket|Record|Report)/;

function isNonEntityQueryIdKey(key: string): boolean {
  return (
    (nonEntityQueryIdSnakeRe.test(key) || nonEntityQueryIdCamelRe.test(key)) &&
    !privateEntityQueryTermRe.test(key)
  );
}

export function normalizeLocalPath(rawUrl: string): LocalNormalizedPath {
  const raw = rawPathname(rawUrl);
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      anomalous: true,
      host: "",
      path: "/",
      template: "/",
      objectIds: [],
      hasBoundaryId: false,
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    raw.includes("\\") ||
    raw.includes(";") ||
    raw.includes("\0") ||
    /\/{2,}|%(?:00|2e|2f|3b|5c|25(?:2e|2f|5c|00))/i.test(raw) ||
    /(?:^|\/)\.\.(?:\/|$)/.test(raw)
  ) {
    return {
      anomalous: true,
      host,
      path: raw,
      template: raw,
      objectIds: [],
      hasBoundaryId: false,
    };
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return {
      anomalous: true,
      host,
      path: raw,
      template: raw,
      objectIds: [],
      hasBoundaryId: false,
    };
  }

  if (
    !decoded.startsWith("/") ||
    decoded.includes("\\") ||
    decoded.includes(";") ||
    /\/{2,}|[\u0000-\u001f\u007f]/.test(decoded) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(decoded)
  ) {
    return {
      anomalous: true,
      host,
      path: decoded,
      template: decoded,
      objectIds: [],
      hasBoundaryId: false,
    };
  }

  const normalized = decoded.length > 1 ? decoded.replace(/\/+$/, "") : decoded;
  const trimmedForCheck = trimTrailingProbeChars(normalized);
  if (
    nonLeaseablePathRe.test(normalized) ||
    (trimmedForCheck !== normalized && nonLeaseablePathRe.test(trimmedForCheck)) ||
    (sensitiveSegmentPathRe.test(normalized) &&
      nextSegmentPrefetchPathRe.test(normalized))
  ) {
    return {
      anomalous: true,
      host,
      path: normalized,
      template: normalized,
      objectIds: [],
      hasBoundaryId: false,
    };
  }

  const parts = normalized === "/" ? [""] : normalized.split("/");
  let inDynamicOrMedia = false;
  let inMediaContainer = false;
  let hasDynamicId = false;
  let hasOpaqueParentId = false;
  let hasBoundaryId = false;
  const objectIds: string[] = [];

  const mapped = parts.map((seg, idx) => {
    if (idx === 0 || !seg) return seg;
    if (uuidRe.test(seg) || hexIdRe.test(seg) || prefixedIdRe.test(seg)) {
      inDynamicOrMedia = true;
      hasDynamicId = true;
      const isBoundary = boundaryIdValues.has(seg.toLowerCase());
      if (
        !isBoundary &&
        (uuidRe.test(seg) || prefixedIdRe.test(seg) || isHighEntropyLocalId(seg))
      ) {
        hasOpaqueParentId = true;
      }
      objectIds.push(seg);
      if (isBoundary) hasBoundaryId = true;
      return "{id}";
    }
    if (numericIdRe.test(seg)) {
      inDynamicOrMedia = true;
      hasDynamicId = true;
      const isNeg = /^-\d+$/.test(seg);
      const isYear = !isNeg && calendarYearRe.test(seg);
      const isPositional = hasOpaqueParentId && !isNeg && /^\d{1,4}$/.test(seg);
      if (!isYear && !isPositional) {
        objectIds.push(seg);
        if (isNeg || boundaryIdValues.has(seg.toLowerCase())) hasBoundaryId = true;
      }
      return "{id}";
    }
    if (
      dateSegmentRe.test(seg) ||
      isOpaqueHighEntropySegment(seg) ||
      colonHexEntityIdRe.test(seg) ||
      (idx >= 3 &&
        referralCodeParentSegRe.test(parts[idx - 1] ?? "") &&
        shortAlnumCodeRe.test(seg) &&
        new Set(seg).size >= 3)
    ) {
      inDynamicOrMedia = true;
      hasDynamicId = true;
      if (isOpaqueParentLocalSegment(seg)) hasOpaqueParentId = true;
      if (
        seg.length <= 48 &&
        hexSweepCandidateRe.test(seg.toLowerCase()) &&
        isHighEntropyLocalId(seg)
      ) {
        objectIds.push(seg);
      }
      return "{id}";
    }
    if (embeddedUuidRe.test(seg)) {
      inDynamicOrMedia = true;
      hasDynamicId = true;
      hasOpaqueParentId = true;
      const extMatch = templateFileExtRe.exec(seg);
      return extMatch?.[1] ? `{file}.${extMatch[1].toLowerCase()}` : "{id}";
    }
    const extMatch = templateFileExtRe.exec(seg);
    if (extMatch?.[1]) {
      const stem = seg.slice(0, extMatch.index);
      if (inDynamicOrMedia || isHighEntropyLocalId(stem) || embeddedHexHashRe.test(stem)) {
        inDynamicOrMedia = true;
        return `{file}.${extMatch[1].toLowerCase()}`;
      }
    }
    if (inDynamicOrMedia && idx === parts.length - 1) {
      const artifactExt = dynamicArtifactExtRe.exec(seg);
      if (artifactExt?.[1]) {
        return `{file}.${artifactExt[1].toLowerCase()}`;
      }
      if (hasDynamicId) {
        const webExt = dynamicWebAssetExtRe.exec(seg);
        if (webExt?.[1]) {
          return `{file}.${webExt[1].toLowerCase()}`;
        }
        if (
          inMediaContainer &&
          seg === seg.trim() &&
          !invisibleFormatCharRe.test(seg) &&
          !seg.startsWith(".") &&
          !seg.endsWith(".") &&
          !sensitiveDynamicLeafExtRe.test(seg) &&
          !sensitiveLeafNameRe.test(seg)
        ) {
          const safeExt = safeDynamicLeafExtRe.exec(seg);
          if (safeExt?.[1] && safeExt.index > 0) {
            return `{file}.${safeExt[1].toLowerCase()}`;
          }
          if (userTitleLeafRe.test(seg)) {
            return "{file}";
          }
        }
      }
    }
    if (mediaContainerSegRe.test(seg)) {
      inDynamicOrMedia = true;
      inMediaContainer = true;
    }
    return seg;
  });

  for (const [key, val] of parsed.searchParams.entries()) {
    const k = key.toLowerCase();
    if (
      !isNonEntityQueryIdKey(key) &&
      (k === "id" ||
        k.endsWith("_id") ||
        /[a-z0-9]Id$/.test(key) ||
        k === "uuid" ||
        k === "tenant" ||
        k === "org" ||
        k === "account" ||
        k === "user")
    ) {
      if (val.length > 0 && val.length <= 128) {
        const lowerVal = val.toLowerCase();
        const isBoundary = boundaryIdValues.has(lowerVal) || /^-\d+$/.test(val);
        const looksLikeId =
          isBoundary ||
          numericIdRe.test(val) ||
          uuidRe.test(val) ||
          hexIdRe.test(val) ||
          prefixedIdRe.test(val) ||
          isOpaqueHighEntropySegment(val);
        if (looksLikeId) {
          objectIds.push(val);
          if (isBoundary) {
            hasBoundaryId = true;
          }
        }
      }
    }
  }

  return {
    anomalous: false,
    host,
    path: normalized || "/",
    template: normalized === "/" ? "/" : mapped.join("/") || "/",
    objectIds,
    hasBoundaryId,
  };
}

function matchesInjectionScreen(value: string): boolean {
  if (injectionScreenRe.test(value)) return true;
  if (value.includes("/*")) {
    const joined = value.replace(/\/\*[^*]{0,64}\*\//g, "");
    const spaced = value.replace(/\/\*[^*]{0,64}\*\//g, " ");
    if (injectionScreenRe.test(joined) || injectionScreenRe.test(spaced)) return true;
  }
  return false;
}

const forgedUaTypoRe =
  /(?:^|\s)mozlila\/|\bbulid\/[a-z0-9._-]+|\bmoblie\s+safari\//i;
const impossibleMozillaMajorRe = /^mozilla\/(?:[6-9]|[1-9]\d+)\.\d/i;
const impossibleAppleWebKitThreePartRe = /\bapplewebkit\/(?:[0-7]?\d)\.\d+\.\d+\b/i;
const impossibleAppleWebKitTwoPartRe = /\bapplewebkit\/(?:[0-7]?\d)\.\d+\b/i;
const webkitBrowserProductRe =
  /\b(?:chrome|chromium|safari|edg(?:e|a|ios)?|crios|fxios|opr|version)\/\d/i;
const impossibleGeckoThreePartRe = /\bgecko\/\d+\.\d+\.\d+\b/i;
const mozillaCommentStartRe = /^mozilla\/\d+\.\d+\s*\(/i;

function extractMozillaPlatformComment(trimmed: string): string | undefined {
  const m = mozillaCommentStartRe.exec(trimmed);
  if (!m) return undefined;
  const openIdx = m[0].length - 1;
  const limit = Math.min(trimmed.length, openIdx + 2048);
  let depth = 0;
  for (let i = openIdx; i < limit; i += 1) {
    const ch = trimmed[i];
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return trimmed.slice(openIdx + 1, i);
      }
    }
  }
  return trimmed.slice(openIdx + 1, limit);
}

// Reject malformed or contradictory synthetic browser User-Agent strings from
// local fast-path leases so they escalate to Lookout Edge for full inspection.
export function isForgedSyntheticBrowserUa(ua: string): boolean {
  const trimmed = ua.trim();
  if (!trimmed) return false;
  if (
    forgedUaTypoRe.test(trimmed) ||
    impossibleMozillaMajorRe.test(trimmed) ||
    impossibleAppleWebKitThreePartRe.test(trimmed) ||
    (impossibleAppleWebKitTwoPartRe.test(trimmed) &&
      webkitBrowserProductRe.test(trimmed)) ||
    impossibleGeckoThreePartRe.test(trimmed)
  ) {
    return true;
  }
  if (/(?:\bchrome|\bchromium)\/\d/i.test(trimmed) && /\bfirefox\/\d/i.test(trimmed)) {
    return true;
  }
  const p = extractMozillaPlatformComment(trimmed);
  if (!p) return false;
  const hasDesktopWin = /\b(?:windows\s+nt|win64|wow64)\b/i.test(p);
  const hasMac = /\b(?:mac\s+os\s+x|macintosh)\b/i.test(p);
  const hasDesktopLinuxDistro = /\b(?:gentoo|ubuntu|debian|centos|fedora|freebsd)\b/i.test(p);
  const hasUnixOs = /\b(?:linux|x11)\b/i.test(p) || hasDesktopLinuxDistro;
  const hasAndroid = /\bandroid\b/i.test(p);
  const hasIos = /\b(?:iphone|ipad)\b/i.test(p);
  const hasMobileOs = hasAndroid || hasIos;
  const hasMsie = /\bmsie\s+\d/i.test(p);
  if (hasDesktopWin && (hasMac || hasUnixOs || hasMobileOs)) return true;
  if (hasMac && hasUnixOs) return true;
  if (hasAndroid && hasDesktopLinuxDistro) return true;
  if (hasIos && hasUnixOs) return true;
  if (hasMsie && (hasUnixOs || hasMobileOs)) return true;
  if (hasMsie && /\b(?:gecko|safari|firefox|chrome|chromium)\/\d/i.test(trimmed)) {
    return true;
  }
  if (/;\s*(?:ver|rev):\d+(?:\.\d+)+(?:\s*;|\s*$)/i.test(p)) {
    return true;
  }
  return false;
}

export function isCleanBrowserWithFetchMeta(
  headers: Headers,
  isAuthenticated = false,
): boolean {
  const ua = headers.get("user-agent") ?? "";
  if (!ua.includes("Mozilla/5.0")) return false;
  if (isForgedSyntheticBrowserUa(ua)) return false;
  if (!headers.get("accept-language")) return false;
  const sfs = (headers.get("sec-fetch-site") ?? "").toLowerCase();
  const hasBearerAuth = /^bearer\s+/i.test((headers.get("authorization") ?? "").trim());
  const authed = isAuthenticated || hasBearerAuth;
  if (
    sfs !== "none" &&
    sfs !== "same-origin" &&
    sfs !== "same-site" &&
    !(authed && (sfs === "cross-site" || sfs === ""))
  ) {
    return false;
  }
  if (/headless|webdriver|phantom/i.test(ua)) {
    return false;
  }
  return true;
}

export function isCleanPublicBrowserHeaders(headers: Headers): boolean {
  const ua = headers.get("user-agent") ?? "";
  if (!ua.includes("Mozilla/5.0")) return false;
  if (isForgedSyntheticBrowserUa(ua)) return false;
  if (!headers.get("accept-language")) return false;
  const sfs = (headers.get("sec-fetch-site") ?? "").toLowerCase();
  const sfm = (headers.get("sec-fetch-mode") ?? "").toLowerCase();
  if (
    sfs &&
    sfs !== "none" &&
    sfs !== "same-origin" &&
    sfs !== "same-site" &&
    !(sfs === "cross-site" && (sfm === "navigate" || sfm === "cors" || sfm === "no-cors"))
  ) {
    return false;
  }
  if (/headless|webdriver|phantom/i.test(ua)) {
    return false;
  }
  return true;
}

const nonMediaAutomationUaRe =
  /(?:headless|webdriver|phantom|^curl\/|^wget\/|python-|urllib|aiohttp|go-http-client|libcurl|libwww-perl|^java\/|axios\/|undici|node-fetch|\bgot\/|^bun\/|^deno\/|http\.rb|faraday|restsharp)/i;

const knownMediaPlayerUaRe =
  /^(?:stagefright\/|applecoremedia\/|exoplayer|androidx\.media3|avfoundation|cfnetwork\/|dalvik\/|vlc\/|lavf\/)/i;

export function isCleanPublicMediaHeaders(headers: Headers): boolean {
  const ua = (headers.get("user-agent") ?? "").trim();
  if (!ua || nonMediaAutomationUaRe.test(ua) || isForgedSyntheticBrowserUa(ua)) return false;
  if (knownMediaPlayerUaRe.test(ua)) return true;
  if (/^mozilla\/5\.0/i.test(ua)) {
    const sfd = (headers.get("sec-fetch-dest") ?? "").toLowerCase();
    return (
      Boolean(headers.get("accept-language")) ||
      Boolean(headers.get("range")) ||
      sfd === "audio" ||
      sfd === "video" ||
      sfd === "image"
    );
  }
  return false;
}

function isSameSiteHostname(a: string, b: string): boolean {
  const ha = a.toLowerCase();
  const hb = b.toLowerCase();
  if (!ha || !hb) return false;
  if (ha === hb) return true;
  const pa = ha.split(".");
  const pb = hb.split(".");
  if (pa.length < 2 || pb.length < 2) return false;
  return (
    pa[pa.length - 1] === pb[pb.length - 1] &&
    pa[pa.length - 2] === pb[pb.length - 2]
  );
}

const localAppOriginSchemeRe =
  /^(?:chrome-extension|moz-extension|safari-web-extension|capacitor|ionic):\/\//i;

export function screenHeadersAndQuery(
  request: Request,
  rawUrl: string,
  trustProxy = false,
): boolean {
  if (hasLeaseDisqualifyingHeaders(request.headers, trustProxy)) return false;
  if ((request.headers.get("upgrade") ?? "").toLowerCase() === "websocket") {
    return false;
  }
  for (const h of uploadHeaders) {
    if (request.headers.has(h)) return false;
  }

  const methodUpper = request.method.toUpperCase();
  const sfm = (request.headers.get("sec-fetch-mode") ?? "").trim().toLowerCase();
  const sfd = (request.headers.get("sec-fetch-dest") ?? "").trim().toLowerCase();
  if (sfm === "navigate" || sfd === "document") {
    const ctMedia =
      (request.headers.get("content-type") ?? "")
        .split(";")[0]
        ?.trim()
        .toLowerCase() ?? "";
    const isNonFormApiCt =
      ctMedia !== "" &&
      ctMedia !== "application/x-www-form-urlencoded" &&
      ctMedia !== "multipart/form-data" &&
      ctMedia !== "text/plain";
    if (
      methodUpper === "PUT" ||
      methodUpper === "PATCH" ||
      methodUpper === "DELETE" ||
      (methodUpper === "POST" && isNonFormApiCt)
    ) {
      return false;
    }
  }
  const rawUa = request.headers.get("user-agent") ?? "";
  if (isForgedSyntheticBrowserUa(rawUa)) {
    return false;
  }
  const secChUa = request.headers.get("sec-ch-ua") ?? "";
  if (/"(?:Google Chrome|Microsoft Edge)"/i.test(secChUa)) {
    if (!/^Mozilla\/5\.0/i.test(rawUa) || !/(?:Chrome|CriOS|EdgA?|EdgiOS)\/\d/i.test(rawUa)) {
      return false;
    }
  }

  let reqHost = "";
  try {
    reqHost = new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return false;
  }
  const isRead = request.method === "GET" || request.method === "HEAD";
  const hasCookie = Boolean(request.headers.get("cookie")?.trim());
  const hasExplicitHeaderAuth = Boolean(
    request.headers.get("authorization")?.trim() || request.headers.get("x-api-key")?.trim(),
  );
  const csrfSafeNonSiteOrigin = !hasCookie || hasExplicitHeaderAuth;
  const referer = request.headers.get("referer");
  if (referer) {
    if (suspiciousOriginOrRefererRe.test(referer)) return false;
    if (!isRead) {
      const trimmedRef = referer.trim();
      const isAllowedNonSiteRef =
        csrfSafeNonSiteOrigin && localAppOriginSchemeRe.test(trimmedRef);
      if (!isAllowedNonSiteRef) {
        try {
          const refHost = new URL(trimmedRef).hostname.toLowerCase();
          if (refHost && reqHost && !isSameSiteHostname(refHost, reqHost)) return false;
        } catch {
          return false;
        }
      }
    }
  }
  const origin = request.headers.get("origin");
  if (origin) {
    if (suspiciousOriginOrRefererRe.test(origin)) return false;
    if (!isRead) {
      const trimmedOrigin = origin.trim();
      const isAllowedNonSiteOrigin =
        csrfSafeNonSiteOrigin &&
        (trimmedOrigin === "null" || localAppOriginSchemeRe.test(trimmedOrigin));
      if (!isAllowedNonSiteOrigin) {
        try {
          const origHost = new URL(trimmedOrigin).hostname.toLowerCase();
          if (origHost && reqHost && !isSameSiteHostname(origHost, reqHost)) return false;
        } catch {
          return false;
        }
      }
    }
  }

  const qIdx = rawUrl.indexOf("?");
  if (qIdx >= 0) {
    const rawQuery = rawUrl.slice(qIdx + 1);
    let decodedQuery = rawQuery;
    try {
      decodedQuery = decodeURIComponent(rawQuery);
    } catch {
      return false;
    }
    if (matchesInjectionScreen(rawQuery) || matchesInjectionScreen(decodedQuery)) {
      return false;
    }
    try {
      const params = new URL(rawUrl).searchParams;
      let count = 0;
      for (const [k, v] of params.entries()) {
        count += 1;
        if (count > 24) return false;
        const lowerKey = k.toLowerCase();
        if (sensitiveQueryNames.has(lowerKey)) return false;
        if (v.length > 2_048) return false;
        if (matchesInjectionScreen(v)) return false;
        if (ssrfUrlKeyRe.test(k)) {
          const urlMatch = externalUrlValueRe.exec(v.trim());
          if (urlMatch?.[1] && !isSameSiteHostname(urlMatch[1], reqHost)) {
            return false;
          }
        }
      }
    } catch {
      return false;
    }
  }
  return true;
}

function isPrivilegedTamperValue(
  key: string,
  val: unknown,
  isChatMessageObj: boolean,
): boolean {
  if (
    key.toLowerCase() === "role" &&
    typeof val === "string" &&
    val.trim().toLowerCase() === "system" &&
    isChatMessageObj
  ) {
    return false;
  }
  if (val === true) return true;
  if (typeof val === "string") {
    const lv = val.trim().toLowerCase();
    return lv === "*" || lv === "true" || privilegedRoleValues.has(lv);
  }
  if (Array.isArray(val)) {
    return val.some(
      (item) =>
        typeof item === "string" &&
        (item.trim() === "*" || privilegedRoleValues.has(item.trim().toLowerCase())),
    );
  }
  return false;
}

function isSuspiciousNumericTamper(key: string, val: unknown): boolean {
  const numeric =
    typeof val === "number"
      ? val
      : typeof val === "string" && /^-?\d+(?:\.\d+)?$/.test(val.trim())
        ? Number(val.trim())
        : Number.NaN;
  if (!Number.isFinite(numeric)) return false;
  const isDiscount = /discount/i.test(key);
  return numeric < 0 || (isDiscount && numeric > 100);
}

export interface BodyScreenOptions {
  readonly isAuthenticated?: boolean | undefined;
  readonly truncated?: boolean | undefined;
  readonly isProseRoute?: boolean | undefined;
  readonly requestHost?: string | undefined;
}

function screenMultipartPrefix(prefix: string): boolean {
  if (!prefix) return false;
  if (hardNonProseRe.test(prefix)) return false;
  const headerMatches = prefix.matchAll(/content-disposition\s*:[^\r\n]{1,512}/gi);
  for (const match of headerMatches) {
    const line = match[0];
    const fnMatch = /filename\*?=(?:UTF-8''|"?)([^";\r\n]+)/i.exec(line);
    if (fnMatch?.[1]) {
      const candidate = fnMatch[1].trim();
      if (
        /(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|%252e|\x00|%00/i.test(candidate) ||
        uploadExtScreenRe.test(candidate)
      ) {
        return false;
      }
    } else if (match.index !== undefined) {
      // Non-file multipart form field: screen leading text value after header separator.
      const afterHeader = prefix.slice(match.index + line.length, match.index + line.length + 1024);
      const sep = afterHeader.indexOf("\r\n\r\n");
      if (sep >= 0) {
        const fieldBody = afterHeader.slice(sep + 4).split(/\r?\n--/, 1)[0] ?? "";
        if (fieldBody && matchesInjectionScreen(fieldBody)) {
          return false;
        }
      }
    }
  }
  return true;
}

export function screenAndExtractBody(
  request: Request,
  rawBody: string | undefined,
  inspectBody: "none" | "screen",
  options?: BodyScreenOptions,
): BodyScreenResult {
  if (request.method === "GET" || request.method === "HEAD") {
    return { clean: true, bodyIds: [], hasBoundaryId: false };
  }
  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  if (ct.includes("xml") || ct.includes("graphql")) {
    return { clean: false, bodyIds: [], hasBoundaryId: false };
  }
  if (ct.includes("multipart")) {
    const clean = Boolean(
      options?.isAuthenticated &&
        rawBody !== undefined &&
        screenMultipartPrefix(rawBody),
    );
    return { clean, bodyIds: [], hasBoundaryId: false };
  }
  if (inspectBody === "none") {
    if (rawBody && (rawBody.trimStart().startsWith("<") || hardNonProseRe.test(rawBody))) {
      return { clean: false, bodyIds: [], hasBoundaryId: false };
    }
    return { clean: true, bodyIds: [], hasBoundaryId: false };
  }
  if (rawBody === undefined) {
    // Pure binary media bodies are never transmitted to the edge API; headers,
    // query, and upload filename overrides are already screened locally.
    return {
      clean: request.body === null || isBinaryMediaContentType(ct),
      bodyIds: [],
      hasBoundaryId: false,
    };
  }
  if (rawBody.length === 0) {
    return { clean: true, bodyIds: [], hasBoundaryId: false };
  }

  const trimmed = rawBody.trimStart();
  if (trimmed.startsWith("<")) {
    return { clean: false, bodyIds: [], hasBoundaryId: false };
  }

  if (hardNonProseRe.test(rawBody)) {
    return { clean: false, bodyIds: [], hasBoundaryId: false };
  }

  if (options?.truncated) {
    if (!options.isAuthenticated || !ct || truncatedBodyTamperRe.test(rawBody)) {
      return { clean: false, bodyIds: [], hasBoundaryId: false };
    }
    if (matchesInjectionScreen(rawBody)) {
      const hasProseKey = /"(?:content|prompts?|messages?|text|body|markdown|comment|description|notes?|code|document|article|post|reply|summary|transcript|context|input|output|html)"\s*:/i.test(
        rawBody.slice(0, 512),
      );
      const allowTruncatedProse =
        Boolean(options.isProseRoute) ||
        (hasProseKey && isNaturalLanguageProse(rawBody.slice(0, 2_048)));
      if (!allowTruncatedProse) {
        return { clean: false, bodyIds: [], hasBoundaryId: false };
      }
      return { clean: true, bodyIds: [], hasBoundaryId: false, hadProseMatch: true };
    }
    return { clean: true, bodyIds: [], hasBoundaryId: false };
  }

  const bodyIds: string[] = [];
  const seenIds = new Set<string>();
  let hasBoundaryId = false;
  const allowProse = Boolean(options?.isAuthenticated);

  if (ct.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return { clean: false, bodyIds: [], hasBoundaryId: false };
    }
    let clean = true;
    let hadProseMatch = false;
    const walk = (
      node: unknown,
      depth: number,
      inProseField: boolean,
      allowFreeText: boolean,
    ): void => {
      if (!clean || depth > 6 || node === null || node === undefined) return;
      if (typeof node === "string") {
        if (node.length <= 8_192) {
          if (hardNonProseRe.test(node)) {
            clean = false;
            return;
          }
          if (matchesInjectionScreen(node)) {
            const allowProseBypass =
              allowProse &&
              (Boolean(options?.isProseRoute) ||
                (inProseField && isNaturalLanguageProse(node, 24, 3)) ||
                (allowFreeText && isNaturalLanguageProse(node, 40, 5)));
            if (allowProseBypass) {
              hadProseMatch = true;
            } else {
              clean = false;
            }
          }
        }
        return;
      }
      if (typeof node !== "object") return;
      if (Array.isArray(node)) {
        if (node.length > 512) {
          clean = false;
          return;
        }
        const limit = Math.min(node.length, 64);
        for (let i = 0; i < limit; i += 1) {
          walk(node[i], depth + 1, inProseField, allowFreeText);
          if (!clean) return;
        }
        return;
      }
      const record = node as Record<string, unknown>;
      const isChatMessageObj =
        "content" in record || "parts" in record || "text" in record;
      for (const [k, v] of Object.entries(record)) {
        const lower = k.toLowerCase();
        if (
          lower === "__proto__" ||
          lower === "prototype" ||
          (lower === "constructor" &&
            typeof v === "object" &&
            v !== null &&
            Object.prototype.hasOwnProperty.call(v, "prototype")) ||
          lower === "$type" ||
          lower === "@type" ||
          lower === "@class" ||
          nosqlOpKeyRe.test(k)
        ) {
          clean = false;
          return;
        }
        if (privilegeKeyRe.test(k) && isPrivilegedTamperValue(k, v, isChatMessageObj)) {
          clean = false;
          return;
        }
        if (moneyOrQtyKeyRe.test(k) && isSuspiciousNumericTamper(k, v)) {
          clean = false;
          return;
        }
        if (
          uploadFilenameKeyRe.test(k) &&
          typeof v === "string" &&
          (/(?:^|[/\\])\.\.(?:[/\\]|$)|%2e%2e|\x00|%00/i.test(v) || uploadExtScreenRe.test(v))
        ) {
          clean = false;
          return;
        }
        if (
          ssrfUrlKeyRe.test(k) &&
          typeof v === "string"
        ) {
          const urlMatch = externalUrlValueRe.exec(v.trim());
          if (
            urlMatch?.[1] &&
            (!options?.requestHost || !isSameSiteHostname(urlMatch[1], options.requestHost))
          ) {
            clean = false;
            return;
          }
        }
        const isStructural = isStructuralFieldKey(k);
        const childProse = isStructural ? false : inProseField || proseFieldKeyRe.test(k);
        if (bodyIdKeyRe.test(k)) {
          if (typeof v === "string") {
            const val = v.trim();
            if (val.length > 0 && val.length <= 128) {
              if (boundaryIdValues.has(val.toLowerCase()) || /^-\d+$/.test(val)) {
                hasBoundaryId = true;
              }
              if (uuidRe.test(val) || prefixedIdRe.test(val)) {
                const lv = val.toLowerCase();
                if (!seenIds.has(lv) && bodyIds.length < 16) {
                  seenIds.add(lv);
                  bodyIds.push(val);
                }
              }
              if (injectionScreenRe.test(val)) {
                clean = false;
                return;
              }
            }
          } else if (typeof v === "number" && Number.isFinite(v) && strictNumericIdKeyRe.test(k)) {
            if (v < 0 || boundaryIdValues.has(String(v))) {
              hasBoundaryId = true;
            }
          } else if (v && typeof v === "object") {
            walk(v, depth + 1, false, false);
          }
        } else {
          walk(v, depth + 1, childProse, !isStructural);
        }
        if (!clean) return;
      }
    };
    walk(parsed, 0, false, true);
    return { clean, bodyIds, hasBoundaryId, ...(hadProseMatch ? { hadProseMatch: true } : {}) };
  }

  if (ct.includes("x-www-form-urlencoded")) {
    const params = new URLSearchParams(rawBody);
    for (const [k, v] of params.entries()) {
      const lower = k.toLowerCase();
      if (
        lower === "__proto__" ||
        lower === "prototype" ||
        nosqlOpKeyRe.test(k) ||
        (privilegeKeyRe.test(k) && isPrivilegedTamperValue(k, v, false)) ||
        (moneyOrQtyKeyRe.test(k) && isSuspiciousNumericTamper(k, v)) ||
        injectionScreenRe.test(v)
      ) {
        return { clean: false, bodyIds: [], hasBoundaryId: false };
      }
      if (ssrfUrlKeyRe.test(k)) {
        const urlMatch = externalUrlValueRe.exec(v.trim());
        if (
          urlMatch?.[1] &&
          (!options?.requestHost || !isSameSiteHostname(urlMatch[1], options.requestHost))
        ) {
          return { clean: false, bodyIds: [], hasBoundaryId: false };
        }
      }
    }
    return { clean: true, bodyIds: [], hasBoundaryId: false };
  }

  if (injectionScreenRe.test(rawBody)) {
    return { clean: false, bodyIds: [], hasBoundaryId: false };
  }
  return { clean: true, bodyIds: [], hasBoundaryId: false };
}

export function authKeyFromSanitizedHeaders(
  headers: Readonly<Record<string, string>>,
): string {
  const auth = headers["authorization"];
  if (auth) return `auth:${auth}`;
  const apiKey = headers["x-api-key"];
  if (apiKey) return `key:${apiKey}`;
  const cookie = headers["cookie"];
  if (cookie && cookie.includes("_lk_session=")) {
    const m = /_lk_session=([0-9a-f]+)/i.exec(cookie);
    if (m?.[1]) return `cookie:${m[1]}`;
  }
  const customAuth = headers["x-lookout-custom-auth"];
  if (customAuth) return `custom:${customAuth}`;
  return "anon";
}

function stableJwtSubFromAuthKey(authKey: string): string | undefined {
  const m = /^auth:bearer\s+[A-Za-z0-9_-]+\.sub\.([0-9a-f]+)$/i.exec(authKey);
  return m?.[1]?.toLowerCase();
}

/**
 * Stable 16-hex digest of a version-normalized User-Agent family so server-vetted
 * native mobile/desktop clients match across OS/app point releases without
 * embedding any client or scanner allowlists in the SDK.
 */
export function uaFamilyHash(ua: string | null | undefined): string | undefined {
  if (!ua) return undefined;
  const trimmed = ua.trim();
  if (!trimmed) return undefined;
  const normalized = trimmed
    .toLowerCase()
    .replace(/\d+(?:[._-]\d+)*/g, "#")
    .replace(/\s+/g, " ")
    .slice(0, 96);
  return sha256Hex(normalized, 16);
}

export interface LocalErrorDecision {
  readonly markHot: boolean;
  readonly reportToEdge: boolean;
  readonly read401Count: number;
}

export interface LocalGateState {
  isSyncedHotIp(peerIp: string | undefined): boolean;
  addSyncedHotIp(peerIp: string | undefined): string | undefined;
  hasSyncedHotIps(): boolean;
  isTrustedUa(ua: string | null | undefined): boolean;
  storeTrustedUaHash(hash: string): boolean;
  hasTemplates(): boolean;
  exportTemplates(now?: number): readonly TemplatePolicyDirective[];
  exportTrustedUaHashes(): readonly string[];
  exportSyncedHotIpHashes(): readonly string[];
  applySync(
    policyVersion: number,
    hotIpHashes?: readonly string[],
    templates?: readonly TemplatePolicyDirective[],
    trustedUaHashes?: readonly string[],
    now?: number,
  ): void;
  knownPolicyVersion(): number;
  templateCount(): number;
  storeClientLease(
    peerIp: string,
    authKey: string,
    uaHash: string,
    lease: ClientLeaseDirective,
    now: number,
  ): void;
  peekClientLease(
    peerIp: string,
    authKey: string,
    uaHash: string,
    now: number,
  ): StoredClientLease | undefined;
  consumeClientLease(
    peerIp: string,
    authKey: string,
    uaHash: string,
    now: number,
  ): boolean;
  storeTemplatePolicy(policy: TemplatePolicyDirective, now: number): boolean;
  matchTemplatePolicy(
    method: string,
    host: string,
    template: string,
    now: number,
  ): TemplatePolicyDirective | undefined;
  evictPeerIp(peerIp: string | undefined): void;
  recordSeenIds(
    peerIp: string | undefined,
    authKey: string,
    ids: readonly string[],
    now: number,
  ): void;
  recordAccessedIds(
    peerIp: string | undefined,
    authKey: string,
    ids: readonly string[],
    now: number,
  ): void;
  evaluateLocalIds(
    peerIp: string | undefined,
    authKey: string,
    ids: readonly string[],
    hasBoundaryId: boolean,
    checkMode: "none" | "media" | "strict",
    now: number,
    allowPublicHighEntropy?: boolean,
    template?: string,
  ): { readonly allowLocal: boolean; readonly hint?: LocalIdHint | undefined };
  checkIpRate(
    peerIp: string,
    maxRpm: number,
    now: number,
    authKey?: string,
    uaHash?: string,
  ): boolean;
  recordLocalError(
    peerIp: string | undefined,
    method: string,
    path: string,
    status: number,
    reportOn4xx: boolean,
    now: number,
  ): LocalErrorDecision;
  checkMutationBurst(
    peerIp: string,
    method: string,
    path: string,
    bodyText: string | undefined,
    now: number,
  ): boolean;
  checkProseBurst(
    peerIp: string | undefined,
    authKey: string,
    now: number,
  ): boolean;
}

const MAX_CLIENT_LEASES = 2_048;
const MAX_TEMPLATES = 2_048;
const MAX_SESSIONS = 1_024;
const MAX_SESSION_IDS = 128;
const MAX_IP_ID_OWNERS = 2_048;
const IP_ID_TTL_MS = 120_000;
const MAX_RATE_IPS = 2_048;
const MAX_RATE_SESSIONS = 4_096;
const MAX_LOCAL_ERRORS = 2_048;
const MAX_MUTATION_KEYS = 512;
const MAX_PROSE_BURST_KEYS = 1_024;
const MAX_CLIENT_LEASE_TTL_SEC = 1_800;
const MAX_CLIENT_LEASE_HITS = 2_000;
const MAX_TEMPLATE_TTL_SEC = 1_800;
const MAX_TRUSTED_UA_HASHES = 256;

interface LocalErrorBucket {
  windowStart: number;
  total4xx: number;
  read401s: number;
  authFailures: number;
  notFoundPaths: Set<string>;
  rejectedMethods: Set<string>;
}

export function createLocalGateState(): LocalGateState {
  let policyVersion = 0;
  let syncedHotIpHashes = new Set<string>();
  let trustedUaHashes = new Set<string>();
  const clientLeases = new Map<string, StoredClientLease>();
  const peerClientKeys = new Map<string, Set<string>>();
  const templates = new Map<string, StoredTemplatePolicy>();
  const sessionSeenIds = new Map<string, { updatedAt: number; ids: Set<string> }>();
  const recentUnseenHexIds = new Map<
    string,
    {
      updatedAt: number;
      entries: Array<{ prefix: string; suffix: string; val: bigint }>;
    }
  >();
  const ipIdOwners = new Map<
    string,
    { updatedAt: number; authKeys: Set<string>; jwtSubs: Set<string>; hasAuthed: boolean }
  >();
  const ipRates = new Map<string, { windowStart: number; count: number }>();
  const sessionRates = new Map<string, { windowStart: number; count: number }>();
  const localErrors = new Map<string, LocalErrorBucket>();
  const mutationBursts = new Map<string, number[]>();
  const proseBursts = new Map<string, number[]>();

  function deleteClientLeaseKey(key: string): void {
    const rec = clientLeases.get(key);
    if (!rec) return;
    clientLeases.delete(key);
    const set = peerClientKeys.get(rec.peerIp);
    if (set) {
      set.delete(key);
      if (set.size === 0) peerClientKeys.delete(rec.peerIp);
    }
  }

  function clientLeaseKey(peerIp: string, authKey: string, uaHash: string): string {
    return `${peerIp}\0${authKey}\0${uaHash}`;
  }

  function templateKey(method: string, host: string, template: string): string {
    return `${method.toUpperCase()} ${host}${template}`;
  }

  function sessionKeyFor(peerIp: string, authKey: string): string {
    return `${peerIp}\0${authKey}`;
  }

  function recordIpIdOwner(
    peerIp: string,
    authKey: string,
    idLower: string,
    now: number,
  ): void {
    if (authKey === "anon" || isSharedSyntheticProxyIp(peerIp)) return;
    const key = `${peerIp}\0${idLower}`;
    let rec = ipIdOwners.get(key);
    if (rec && now - rec.updatedAt >= IP_ID_TTL_MS) {
      ipIdOwners.delete(key);
      rec = undefined;
    }
    if (!rec) {
      if (ipIdOwners.size >= MAX_IP_ID_OWNERS) {
        const oldest = ipIdOwners.keys().next().value;
        if (oldest !== undefined) ipIdOwners.delete(oldest);
      }
      rec = { updatedAt: now, authKeys: new Set(), jwtSubs: new Set(), hasAuthed: true };
      ipIdOwners.set(key, rec);
    }
    rec.updatedAt = now;
    rec.hasAuthed = true;
    if (rec.authKeys.size < 8) rec.authKeys.add(authKey);
    const sub = stableJwtSubFromAuthKey(authKey);
    if (sub && rec.jwtSubs.size < 8) rec.jwtSubs.add(sub);
  }

  function trackUnseenHexSweep(
    recentKey: string,
    idLower: string,
    now: number,
  ): boolean {
    if (idLower.length > 48) return false;
    const match = hexSweepCandidateRe.exec(idLower);
    const hex = match?.[2];
    if (!hex) return false;
    const prefix = match[1] ?? "";
    const suffix = match[3] ?? "";
    const val = BigInt(`0x${hex}`);

    let rec = recentUnseenHexIds.get(recentKey);
    if (rec && now - rec.updatedAt >= IP_ID_TTL_MS) {
      recentUnseenHexIds.delete(recentKey);
      rec = undefined;
    }
    if (!rec) {
      if (recentUnseenHexIds.size >= MAX_SESSIONS) {
        const oldest = recentUnseenHexIds.keys().next().value;
        if (oldest !== undefined) recentUnseenHexIds.delete(oldest);
      }
      rec = { updatedAt: now, entries: [] };
      recentUnseenHexIds.set(recentKey, rec);
    }
    rec.updatedAt = now;

    const peerVals: bigint[] = [];
    let alreadyTracked = false;
    let isSweep = false;
    for (const entry of rec.entries) {
      if (entry.prefix !== prefix || entry.suffix !== suffix) continue;
      if (entry.val === val) {
        alreadyTracked = true;
        continue;
      }
      peerVals.push(entry.val);
      const diff = val > entry.val ? val - entry.val : entry.val - val;
      if (diff >= 1n && diff <= 256n) {
        isSweep = true;
      }
    }
    if (!isSweep && peerVals.length >= 2) {
      const sorted = [...peerVals, val].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      for (let i = 2; i < sorted.length; i += 1) {
        const gap = sorted[i]! - sorted[i - 1]!;
        if (gap > 0n && gap === sorted[i - 1]! - sorted[i - 2]!) {
          isSweep = true;
          break;
        }
      }
    }
    if (!alreadyTracked) {
      if (rec.entries.length >= 16) rec.entries.shift();
      rec.entries.push({ prefix, suffix, val });
    }
    return isSweep;
  }

  return {
    isSyncedHotIp(peerIp: string | undefined): boolean {
      if (!peerIp || isSharedSyntheticProxyIp(peerIp) || syncedHotIpHashes.size === 0) return false;
      return syncedHotIpHashes.has(sha256Hex(peerIp, 16));
    },

    addSyncedHotIp(peerIp: string | undefined): string | undefined {
      if (!peerIp || isSharedSyntheticProxyIp(peerIp)) return undefined;
      const h = sha256Hex(peerIp, 16);
      if (!syncedHotIpHashes.has(h) && syncedHotIpHashes.size >= 512) {
        const oldest = syncedHotIpHashes.values().next().value;
        if (oldest !== undefined) syncedHotIpHashes.delete(oldest);
      }
      syncedHotIpHashes.add(h);
      return h;
    },

    hasSyncedHotIps(): boolean {
      return syncedHotIpHashes.size > 0;
    },

    isTrustedUa(ua: string | null | undefined): boolean {
      if (!ua || trustedUaHashes.size === 0) return false;
      const h = uaFamilyHash(ua);
      return h !== undefined && trustedUaHashes.has(h);
    },

    storeTrustedUaHash(hash: string): boolean {
      if (!hash || trustedUaHashes.has(hash)) return false;
      if (trustedUaHashes.size >= MAX_TRUSTED_UA_HASHES) {
        const oldest = trustedUaHashes.values().next().value;
        if (oldest !== undefined) trustedUaHashes.delete(oldest);
      }
      trustedUaHashes.add(hash);
      return true;
    },

    hasTemplates(): boolean {
      return templates.size > 0;
    },

    templateCount(): number {
      return templates.size;
    },

    exportTemplates(now = Date.now()): readonly TemplatePolicyDirective[] {
      const out: TemplatePolicyDirective[] = [];
      for (const [key, rec] of templates) {
        if (now >= rec.expiresAt) {
          templates.delete(key);
          continue;
        }
        out.push(rec.policy);
      }
      return out;
    },

    exportTrustedUaHashes(): readonly string[] {
      return [...trustedUaHashes];
    },

    exportSyncedHotIpHashes(): readonly string[] {
      return [...syncedHotIpHashes];
    },

    applySync(
      nextVersion: number,
      hotIpHashes?: readonly string[],
      nextTemplates?: readonly TemplatePolicyDirective[],
      nextTrustedUaHashes?: readonly string[],
      now = Date.now(),
    ): void {
      if (nextVersion > 0) policyVersion = nextVersion;
      if (hotIpHashes) {
        syncedHotIpHashes = new Set(hotIpHashes);
      }
      if (nextTrustedUaHashes) {
        const merged = new Set(trustedUaHashes);
        for (const h of nextTrustedUaHashes) {
          if (!h) continue;
          if (merged.size >= MAX_TRUSTED_UA_HASHES) break;
          merged.add(h);
        }
        trustedUaHashes = merged;
      }
      if (nextTemplates) {
        for (const tpl of nextTemplates) {
          this.storeTemplatePolicy(tpl, now);
        }
      } else if (templates.size > 0) {
        // Server confirmed our policy version is current: renew cached template TTLs.
        for (const [key, rec] of templates) {
          const ttlSec = Math.max(0, Math.min(rec.policy.ttlSec || MAX_TEMPLATE_TTL_SEC, MAX_TEMPLATE_TTL_SEC));
          if (ttlSec > 0) {
            templates.set(key, {
              policy: rec.policy,
              expiresAt: Math.max(rec.expiresAt, now + ttlSec * 1_000),
            });
          }
        }
      }
    },

    knownPolicyVersion(): number {
      return policyVersion;
    },

    storeClientLease(
      peerIp: string,
      authKey: string,
      uaHash: string,
      lease: ClientLeaseDirective,
      now: number,
    ): void {
      const ttlSec = Math.max(0, Math.min(lease.ttlSec || 0, MAX_CLIENT_LEASE_TTL_SEC));
      const maxHits = Math.max(0, Math.min(lease.maxHits || 0, MAX_CLIENT_LEASE_HITS));
      if (!peerIp || ttlSec <= 0 || maxHits <= 0) return;

      const key = clientLeaseKey(peerIp, authKey, uaHash);
      if (clientLeases.has(key)) {
        deleteClientLeaseKey(key);
      } else if (clientLeases.size >= MAX_CLIENT_LEASES) {
        const oldest = clientLeases.keys().next().value;
        if (oldest !== undefined) deleteClientLeaseKey(oldest);
      }
      clientLeases.set(key, {
        expiresAt: now + ttlSec * 1_000,
        remainingHits: maxHits,
        peerIp,
      });
      let set = peerClientKeys.get(peerIp);
      if (!set) {
        set = new Set();
        peerClientKeys.set(peerIp, set);
      }
      set.add(key);
    },

    peekClientLease(
      peerIp: string,
      authKey: string,
      uaHash: string,
      now: number,
    ): StoredClientLease | undefined {
      const key = clientLeaseKey(peerIp, authKey, uaHash);
      const rec = clientLeases.get(key);
      if (!rec) return undefined;
      if (now >= rec.expiresAt || rec.remainingHits <= 0) {
        deleteClientLeaseKey(key);
        return undefined;
      }
      return rec;
    },

    consumeClientLease(
      peerIp: string,
      authKey: string,
      uaHash: string,
      now: number,
    ): boolean {
      const key = clientLeaseKey(peerIp, authKey, uaHash);
      const rec = clientLeases.get(key);
      if (!rec || now >= rec.expiresAt || rec.remainingHits <= 0) {
        if (rec) deleteClientLeaseKey(key);
        return false;
      }
      rec.remainingHits -= 1;
      if (rec.remainingHits <= 0) deleteClientLeaseKey(key);
      return true;
    },

    storeTemplatePolicy(policy: TemplatePolicyDirective, now: number): boolean {
      const ttlSec = Math.max(0, Math.min(policy.ttlSec || 0, MAX_TEMPLATE_TTL_SEC));
      if (!policy.method || !policy.template || ttlSec <= 0) return false;
      const key = templateKey(
        policy.method,
        (policy.host ?? "").toLowerCase(),
        policy.template,
      );
      const prev = templates.get(key)?.policy;
      const changed =
        !prev ||
        prev.scope !== policy.scope ||
        prev.requireAuth !== policy.requireAuth ||
        prev.inspectBody !== policy.inspectBody ||
        prev.checkIds !== policy.checkIds ||
        prev.extractIds !== policy.extractIds ||
        Boolean(prev.reportOn4xx) !== Boolean(policy.reportOn4xx);
      if (prev) {
        templates.delete(key);
      } else if (templates.size >= MAX_TEMPLATES) {
        const oldest = templates.keys().next().value;
        if (oldest !== undefined) templates.delete(oldest);
      }
      templates.set(key, { policy, expiresAt: now + ttlSec * 1_000 });
      return changed;
    },

    matchTemplatePolicy(
      method: string,
      host: string,
      template: string,
      now: number,
    ): TemplatePolicyDirective | undefined {
      const m = method.toUpperCase();
      const lowerHost = host.toLowerCase();
      const hostKey = templateKey(m, lowerHost, template);
      const genericKey = templateKey(m, "", template);
      for (const key of [hostKey, genericKey]) {
        const rec = templates.get(key);
        if (!rec) continue;
        if (now >= rec.expiresAt) {
          templates.delete(key);
          continue;
        }
        templates.delete(key);
        templates.set(key, rec);
        return rec.policy;
      }
      if (m === "GET" || m === "HEAD") {
        const prefixMatch = /^\/([a-z][a-z0-9-]{0,31})\/(.+)$/.exec(template);
        if (prefixMatch?.[1] && prefixMatch[2]) {
          const subSegs = prefixMatch[2].split("/");
          const lastSeg = subSegs[subSegs.length - 1] ?? "";
          const hasDisallowedSub = subSegs.some(
            (seg) =>
              !seg ||
              seg.startsWith(".") ||
              /^(?:api|v\d+|auth|admin|internal|debug|graphql|mcp|rpc|rest|exports?|webhooks?|users?|accounts?|billing|settings|orders?|invoices?|\{id\})$/i.test(
                seg,
              ) ||
              /^-?\d+$/.test(seg),
          );
          if (lastSeg && !hasDisallowedSub && !/\.[a-z0-9]{1,8}$/i.test(lastSeg)) {
            const prefixTpl = `/${prefixMatch[1]}/{slug}`;
            for (const key of [
              templateKey(m, lowerHost, prefixTpl),
              templateKey(m, "", prefixTpl),
            ]) {
              const rec = templates.get(key);
              if (!rec) continue;
              if (now >= rec.expiresAt) {
                templates.delete(key);
                continue;
              }
              if (rec.policy.scope === "public" && !rec.policy.requireAuth) {
                templates.delete(key);
                templates.set(key, rec);
                return rec.policy;
              }
            }
          }
        }
      }
      return undefined;
    },

    evictPeerIp(peerIp: string | undefined): void {
      if (!peerIp) return;
      const keys = peerClientKeys.get(peerIp);
      if (keys) {
        for (const k of keys) clientLeases.delete(k);
        peerClientKeys.delete(peerIp);
      }
    },

    recordSeenIds(
      peerIp: string | undefined,
      authKey: string,
      ids: readonly string[],
      now: number,
    ): void {
      if (!peerIp || ids.length === 0) return;
      const sk = sessionKeyFor(peerIp, authKey);
      let rec = sessionSeenIds.get(sk);
      if (!rec) {
        if (sessionSeenIds.size >= MAX_SESSIONS) {
          const oldest = sessionSeenIds.keys().next().value;
          if (oldest !== undefined) sessionSeenIds.delete(oldest);
        }
        rec = { updatedAt: now, ids: new Set() };
        sessionSeenIds.set(sk, rec);
      }
      rec.updatedAt = now;
      for (const raw of ids) {
        const idLower = raw.toLowerCase();
        if (rec.ids.size < MAX_SESSION_IDS) {
          rec.ids.add(idLower);
        }
        recordIpIdOwner(peerIp, authKey, idLower, now);
      }
    },

    recordAccessedIds(
      peerIp: string | undefined,
      authKey: string,
      ids: readonly string[],
      now: number,
    ): void {
      if (!peerIp || authKey === "anon" || ids.length === 0) return;
      for (const raw of ids) {
        recordIpIdOwner(peerIp, authKey, raw.toLowerCase(), now);
      }
    },

    evaluateLocalIds(
      peerIp: string | undefined,
      authKey: string,
      ids: readonly string[],
      hasBoundaryId: boolean,
      checkMode: "none" | "media" | "strict",
      now: number,
      allowPublicHighEntropy = false,
      template?: string,
    ): { readonly allowLocal: boolean; readonly hint?: LocalIdHint | undefined } {
      if (hasBoundaryId) {
        return { allowLocal: false };
      }
      if (ids.length === 0 || checkMode === "none") {
        return { allowLocal: true };
      }
      if (!peerIp) {
        return { allowLocal: false };
      }

      const sk = sessionKeyFor(peerIp, authKey);
      const seenSet = sessionSeenIds.get(sk)?.ids;
      const curSub = stableJwtSubFromAuthKey(authKey);
      const isSyntheticIp = isSharedSyntheticProxyIp(peerIp);
      let allSeenBySelf = true;
      let anyCrossSession = false;
      let anyDiffSub = false;
      let anyDualTransportForward = false;
      let anyAuthStrip = false;
      let anyUnseenLowEntropy = false;
      let anyUnseenHexSweep = false;

      for (const raw of ids) {
        const idLower = raw.toLowerCase();
        const seenBySelf = Boolean(seenSet?.has(idLower));
        if (!seenBySelf) allSeenBySelf = false;

        const owner = isSyntheticIp
          ? undefined
          : ipIdOwners.get(`${peerIp}\0${idLower}`);
        if (owner && now - owner.updatedAt < IP_ID_TTL_MS) {
          if (authKey === "anon" && owner.hasAuthed) {
            anyAuthStrip = true;
          } else if (
            authKey !== "anon" &&
            !seenBySelf &&
            !owner.authKeys.has(authKey)
          ) {
            const diffAuth = [...owner.authKeys].some((k) => k !== authKey);
            const sameSub =
              curSub !== undefined && owner.jwtSubs.has(curSub);
            const diffSub =
              curSub !== undefined &&
              owner.jwtSubs.size > 0 &&
              !sameSub;
            const isHighEntropy = isHighEntropyLocalId(raw);
            const isPureDualTransport =
              isHighEntropy &&
              !diffSub &&
              ((authKey.startsWith("auth:") &&
                [...owner.authKeys].some((k) => k.startsWith("cookie:")) &&
                ![...owner.authKeys].some(
                  (k) => k.startsWith("auth:") && k !== authKey,
                )) ||
                (authKey.startsWith("cookie:") &&
                  [...owner.authKeys].some((k) => k.startsWith("auth:")) &&
                  ![...owner.authKeys].some(
                    (k) => k.startsWith("cookie:") && k !== authKey,
                  )));
            if (
              diffSub ||
              (diffAuth &&
                !sameSub &&
                !isPureDualTransport &&
                !(checkMode === "media" && isHighEntropy))
            ) {
              anyCrossSession = true;
              if (diffSub) anyDiffSub = true;
            } else if (isPureDualTransport) {
              anyDualTransportForward = true;
            }
          }
        }

        if (!seenBySelf) {
          const highEntropy = isHighEntropyLocalId(raw);
          if (!highEntropy || (authKey === "anon" && !allowPublicHighEntropy)) {
            anyUnseenLowEntropy = true;
          } else if (
            checkMode === "strict" &&
            trackUnseenHexSweep(`${sk}\0${template ?? ""}`, idLower, now)
          ) {
            anyUnseenHexSweep = true;
          }
        }
      }

      if (anyAuthStrip) {
        return { allowLocal: false, hint: { authStrip: true } };
      }
      if (anyCrossSession) {
        return {
          allowLocal: false,
          hint: anyDiffSub
            ? { crossSession: true, diffSub: true }
            : { crossSession: true },
        };
      }
      if (anyDualTransportForward || anyUnseenLowEntropy || anyUnseenHexSweep) {
        return { allowLocal: false };
      }
      return {
        allowLocal: true,
        ...(allSeenBySelf ? { hint: { seenBySelf: true } } : {}),
      };
    },

    checkIpRate(
      peerIp: string,
      maxRpm: number,
      now: number,
      authKey?: string,
      uaHash?: string,
    ): boolean {
      const isAuthed = Boolean(authKey && authKey !== "anon");
      const sessionKey = isAuthed
        ? `${peerIp}\0a:${authKey}`
        : `${peerIp}\0u:${uaHash ?? ""}`;
      let srec = sessionRates.get(sessionKey);
      if (!srec) {
        if (sessionRates.size >= MAX_RATE_SESSIONS) {
          const oldest = sessionRates.keys().next().value;
          if (oldest !== undefined) sessionRates.delete(oldest);
        }
        srec = { windowStart: now, count: 0 };
        sessionRates.set(sessionKey, srec);
      } else if (now - srec.windowStart >= 60_000) {
        srec.windowStart = now;
        srec.count = 0;
      }
      if (srec.count >= maxRpm) return false;
      srec.count += 1;

      if (isSharedSyntheticProxyIp(peerIp)) return true;

      const ipLimit =
        maxRpm <= 30
          ? Math.max(maxRpm * 2, 40)
          : isAuthed
            ? Math.max(maxRpm * 4, 600)
            : Math.max(maxRpm * 4, 480);
      let rec = ipRates.get(peerIp);
      if (!rec) {
        if (ipRates.size >= MAX_RATE_IPS) {
          const oldest = ipRates.keys().next().value;
          if (oldest !== undefined) ipRates.delete(oldest);
        }
        rec = { windowStart: now, count: 0 };
        ipRates.set(peerIp, rec);
      } else if (now - rec.windowStart >= 60_000) {
        rec.windowStart = now;
        rec.count = 0;
      }
      if (rec.count >= ipLimit) return false;
      rec.count += 1;
      return true;
    },

    recordLocalError(
      peerIp: string | undefined,
      method: string,
      path: string,
      status: number,
      reportOn4xx: boolean,
      now: number,
    ): LocalErrorDecision {
      if (!peerIp || status < 400 || status >= 500) {
        return { markHot: false, reportToEdge: false, read401Count: 0 };
      }
      if (isSharedSyntheticProxyIp(peerIp)) {
        const m = method.toUpperCase();
        const isRead = m === "GET" || m === "HEAD";
        return {
          markHot: false,
          reportToEdge: Boolean(reportOn4xx && !isRead),
          read401Count: 0,
        };
      }
      let bucket = localErrors.get(peerIp);
      if (!bucket) {
        if (localErrors.size >= MAX_LOCAL_ERRORS) {
          const oldest = localErrors.keys().next().value;
          if (oldest !== undefined) localErrors.delete(oldest);
        }
        bucket = {
          windowStart: now,
          total4xx: 0,
          read401s: 0,
          authFailures: 0,
          notFoundPaths: new Set(),
          rejectedMethods: new Set(),
        };
        localErrors.set(peerIp, bucket);
      } else if (now - bucket.windowStart >= 60_000) {
        bucket.windowStart = now;
        bucket.total4xx = 0;
        bucket.read401s = 0;
        bucket.authFailures = 0;
        bucket.notFoundPaths.clear();
        bucket.rejectedMethods.clear();
      }

      const m = method.toUpperCase();
      const isRead = m === "GET" || m === "HEAD";
      if (isRead && status === 401) {
        bucket.read401s += 1;
        return {
          markHot: bucket.read401s >= 6,
          reportToEdge: false,
          read401Count: bucket.read401s,
        };
      }

      bucket.total4xx += 1;
      if (reportOn4xx && !isRead) {
        bucket.authFailures += 1;
        return { markHot: true, reportToEdge: true, read401Count: bucket.read401s };
      }
      if (status === 401 || status === 403) {
        bucket.authFailures += 1;
        const escalate = bucket.authFailures >= 2;
        return { markHot: escalate, reportToEdge: escalate, read401Count: bucket.read401s };
      }
      if (status === 404) {
        if (bucket.notFoundPaths.size < 16) bucket.notFoundPaths.add(path);
        const escalate = bucket.notFoundPaths.size >= 2;
        return { markHot: escalate, reportToEdge: escalate, read401Count: bucket.read401s };
      }
      if (status === 405 && !isRead) {
        if (bucket.rejectedMethods.size < 8) bucket.rejectedMethods.add(m);
        const escalate = bucket.rejectedMethods.size >= 2;
        return { markHot: escalate, reportToEdge: escalate, read401Count: bucket.read401s };
      }
      return {
        markHot: bucket.total4xx >= 3,
        reportToEdge: false,
        read401Count: bucket.read401s,
      };
    },

    checkMutationBurst(
      peerIp: string,
      method: string,
      path: string,
      bodyText: string | undefined,
      now: number,
    ): boolean {
      const exactKey = `${peerIp}\0${method}\0${path}\0${bodyText ? sha256Hex(bodyText, 12) : "0"}`;
      let canonicalKey: string | undefined;
      if (bodyText && bodyText.trimStart().startsWith("{")) {
        try {
          const parsed = JSON.parse(bodyText) as Record<string, unknown>;
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            const entries: string[] = [];
            let strippedNonces = 0;
            for (const [k, v] of Object.entries(parsed)) {
              if (/^(?:_?nonce|ts|timestamp|time|req(?:uest)?_?id|requestid|client_?id|clientid|trace_?id|traceid|correlation_?id|correlationid|idempotency_?key|idempotencykey|rand(?:om)?|uuid|seq|attempt|retry|pad(?:ding)?|junk|noise|dummy|salt|cache_?bust(?:er)?|cb|_|t|r|n|x\d*)$/i.test(k)) {
                strippedNonces += 1;
                continue;
              }
              if (typeof v === "string") {
                entries.push(`${k}=${v.length > 64 ? sha256Hex(v, 12) : v}`);
              } else if (typeof v === "number" || typeof v === "boolean") {
                entries.push(`${k}=${String(v)}`);
              } else if (v !== null && v !== undefined) {
                try {
                  const serialized = JSON.stringify(v);
                  entries.push(
                    `${k}=${serialized.length > 128 ? sha256Hex(serialized, 12) : serialized}`,
                  );
                } catch {
                  // ignore
                }
              }
              if (entries.length >= 24) break;
            }
            if (entries.length > 0) {
              entries.sort();
              canonicalKey = `${peerIp}\0${method}\0${path}\0c:${sha256Hex(entries.join("&"), 12)}`;
            } else if (strippedNonces > 0) {
              canonicalKey = `${peerIp}\0${method}\0${path}\0c:nonce_only`;
            }
          }
        } catch {
          // ignore
        }
      }
      const keys =
        canonicalKey && canonicalKey !== exactKey ? [exactKey, canonicalKey] : [exactKey];
      let ok = true;
      for (const key of keys) {
        const prev = mutationBursts.get(key) ?? [];
        const recent = prev.filter((t) => now - t <= 250);
        recent.push(now);
        if (!mutationBursts.has(key) && mutationBursts.size >= MAX_MUTATION_KEYS) {
          const oldest = mutationBursts.keys().next().value;
          if (oldest !== undefined) mutationBursts.delete(oldest);
        }
        mutationBursts.set(key, recent);
        if (recent.length >= 2) ok = false;
      }
      // 2+ identical (or nonce-padded) mutations within 250ms always escalate to Lookout Edge.
      return ok;
    },

    checkProseBurst(
      peerIp: string | undefined,
      authKey: string,
      now: number,
    ): boolean {
      if (!peerIp || authKey === "anon") return false;
      const keys = isSharedSyntheticProxyIp(peerIp)
        ? [`${peerIp}\0${authKey}`]
        : [`${peerIp}\0${authKey}`, `${peerIp}\0_ip`];
      let ok = true;
      for (let i = 0; i < keys.length; i++) {
        const key = keys[i]!;
        const limit = i === 0 ? 2 : 4;
        const prev = proseBursts.get(key) ?? [];
        const recent = prev.filter((t) => now - t <= 20_000);
        recent.push(now);
        if (!proseBursts.has(key) && proseBursts.size >= MAX_PROSE_BURST_KEYS) {
          const oldest = proseBursts.keys().next().value;
          if (oldest !== undefined) proseBursts.delete(oldest);
        }
        proseBursts.set(key, recent);
        if (recent.length >= limit) ok = false;
      }
      // Allow a single benign prose/code snippet locally; 2+ per session or 4+ per IP within 20s escalate.
      return ok;
    },
  };
}
