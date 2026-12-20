//! Provider metadata and UI catalog.
//!
//! Metadata comes from the bundled rclone-extra `config providers` output
//! (`assets/providers.json`, rclone v1.76.1-extra). The catalog is the curated
//! layering on top: display names, fixed presets, auth kind and hints.

// Stage A ships the catalog and dynamic field builder ahead of the Stage B UI.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer};

const PROVIDERS_JSON: &str = include_str!("../assets/providers.json");

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// Fields mirror the rclone JSON schema; Stage B consumes the ones not yet read here.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Example {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub help: String,
    /// Optional gating value: the example applies when the backend's
    /// `provider` option equals this value.
    #[serde(default)]
    pub provider: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OptionSpec {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub default: serde_json::Value,
    #[serde(default, deserialize_with = "null_to_default")]
    pub examples: Vec<Example>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub hide: i64,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub is_password: bool,
    #[serde(default)]
    pub advanced: bool,
    #[serde(default)]
    pub exclusive: bool,
    #[serde(default)]
    pub sensitive: bool,
    /// rclone's `Provider` gate: the option is shown when the backend's
    /// `provider` option equals this value.
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default, rename = "Type")]
    pub option_type: String,
    #[serde(default)]
    pub default_str: String,
    #[serde(default, rename = "Value", deserialize_with = "null_to_default")]
    pub value_str: String,
}

impl OptionSpec {
    pub fn is_hidden(&self) -> bool {
        self.hide != 0
    }

    pub fn is_secret(&self) -> bool {
        self.is_password || self.sensitive
    }

    /// Default rendered as the string a form control would hold.
    pub fn default_text(&self) -> String {
        if !self.default_str.is_empty() {
            return self.default_str.clone();
        }
        match &self.default {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => String::new(),
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Provider {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub options: Vec<OptionSpec>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub aliases: Vec<String>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub hide: bool,
}

impl Provider {
    pub fn option(&self, name: &str) -> Option<&OptionSpec> {
        self.options.iter().find(|o| o.name == name)
    }
}

pub struct ProviderDb {
    pub providers: Vec<Provider>,
}

static DB: OnceLock<ProviderDb> = OnceLock::new();

/// Parsed `config providers` output from the bundled rclone-extra build.
pub fn db() -> &'static ProviderDb {
    DB.get_or_init(|| ProviderDb {
        providers: serde_json::from_str::<Vec<Provider>>(PROVIDERS_JSON.trim_start_matches('\u{feff}'))
            .expect("providers.json"),
    })
}

/// Case-insensitive lookup by backend name or prefix.
pub fn backend(name: &str) -> Option<&'static Provider> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let providers = &db().providers;
    providers
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name) || p.prefix.eq_ignore_ascii_case(name))
}

/// All backends, sorted by display name for list UIs.
pub fn backends() -> Vec<&'static Provider> {
    let mut list: Vec<&'static Provider> = db().providers.iter().collect();
    list.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    list
}

/// OAuth inference: the backend has `token`, `client_id` and `auth_url`
/// options. 17 providers in rclone-extra match (internxt/sugarsync do not).
pub fn provider_has_oauth(p: &Provider) -> bool {
    ["token", "client_id", "auth_url"]
        .iter()
        .all(|needle| p.options.iter().any(|o| o.name == *needle))
}

pub fn is_oauth_backend(name: &str) -> bool {
    backend(name).map(provider_has_oauth).unwrap_or(false)
}

// ---------------------------------------------------------------- catalog

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    OAuth,
    S3,
    Password,
    ApiKey,
    Special,
    Virtual,
}

impl AuthKind {
    pub fn label(&self) -> &'static str {
        match self {
            AuthKind::OAuth => "OAuth",
            AuthKind::S3 => "S3 key",
            AuthKind::Password => "Password",
            AuthKind::ApiKey => "API key/token",
            AuthKind::Special => "Special",
            AuthKind::Virtual => "Virtual",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AuthKind::OAuth => "oauth",
            AuthKind::S3 => "s3",
            AuthKind::Password => "password",
            AuthKind::ApiKey => "apikey",
            AuthKind::Special => "special",
            AuthKind::Virtual => "virtual",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Cloud,
    S3,
    Protocol,
    Extra,
    Local,
    Virtual,
    Other,
}

impl Category {
    pub fn label(&self) -> &'static str {
        match self {
            Category::Cloud => "Cloud storage",
            Category::S3 => "S3-compatible",
            Category::Protocol => "Protocols & servers",
            Category::Extra => "Extra (rclone-extra)",
            Category::Local => "Local",
            Category::Virtual => "Virtual wrappers",
            Category::Other => "Other",
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct CatalogEntry {
    pub display: &'static str,
    pub backend: &'static str,
    /// Fixed rclone config options written for this brand, e.g. s3 provider.
    pub presets: &'static [(&'static str, &'static str)],
    pub auth: AuthKind,
    pub category: Category,
    pub hint_url: &'static str,
    pub hint_host: &'static str,
    pub note: &'static str,
    pub keywords: &'static str,
}

macro_rules! s3_entry {
    ($display:literal, $value:literal, $note:literal, $kw:literal) => {
        CatalogEntry {
            display: $display,
            backend: "s3",
            presets: &[("provider", $value)],
            auth: AuthKind::S3,
            category: Category::S3,
            hint_url: "",
            hint_host: "",
            note: $note,
            keywords: $kw,
        }
    };
}

macro_rules! entry {
    ($display:literal, $backend:literal, $presets:expr, $auth:ident, $cat:ident, $url:literal, $host:literal, $note:literal, $kw:literal) => {
        CatalogEntry {
            display: $display,
            backend: $backend,
            presets: $presets,
            auth: AuthKind::$auth,
            category: Category::$cat,
            hint_url: $url,
            hint_host: $host,
            note: $note,
            keywords: $kw,
        }
    };
}

pub const CATALOG: &[CatalogEntry] = &[
    // ---------------- S3-compatible (backend "s3", provider preset)
    s3_entry!("Amazon S3", "AWS", "AWS access key ID + secret; region and optional endpoint.", "aws amazon s3"),
    s3_entry!("Alibaba Cloud OSS", "Alibaba", "Alibaba Cloud Object Storage (OSS); access key ID + secret.", "alibaba aliyun oss"),
    s3_entry!("ArvanCloud AOS", "ArvanCloud", "ArvanCloud Object Storage (AOS).", "arvan arvancloud aos"),
    s3_entry!("Autonomys Auto Drive", "Autonomys", "Autonomys Auto Drive S3 gateway.", "autonomys auto drive"),
    s3_entry!("Bizfly Cloud Simple Storage", "BizflyCloud", "Bizfly Cloud Simple Storage.", "bizflycloud bizfly"),
    s3_entry!("Ceph", "Ceph", "Ceph RADOS Gateway S3 endpoint.", "ceph rados"),
    s3_entry!("China Mobile Ecloud EOS", "ChinaMobile", "China Mobile Ecloud Elastic Object Storage.", "china mobile ecloud eos"),
    s3_entry!("Clever Cloud Cellar", "Cellar", "Clever Cloud Cellar Object Storage.", "clever cloud cellar"),
    s3_entry!("Cloudflare R2", "Cloudflare", "Cloudflare R2; access key ID + secret, endpoint auto-filled.", "cloudflare r2"),
    s3_entry!("Cubbit DS3", "Cubbit", "Cubbit DS3 Object Storage.", "cubbit ds3"),
    s3_entry!("DigitalOcean Spaces", "DigitalOcean", "DigitalOcean Spaces; region selects the endpoint.", "digitalocean spaces do"),
    s3_entry!("Dreamhost", "Dreamhost", "Dreamhost DreamObjects.", "dreamhost dreamobjects"),
    s3_entry!("Exaba", "Exaba", "Exaba Object Storage.", "exaba"),
    s3_entry!("Fastly Object Storage", "Fastly", "Fastly Object Storage.", "fastly"),
    s3_entry!("FileLu S5 (S3)", "FileLu", "FileLu S5 S3-compatible endpoint.", "filelu s5"),
    s3_entry!("FlashBlade", "FlashBlade", "Pure Storage FlashBlade Object Storage.", "flashblade pure storage"),
    s3_entry!("Google Cloud Storage (S3)", "GCS", "GCS S3 interoperability (HMAC keys), distinct from the native OAuth backend.", "google cloud storage gcs s3"),
    s3_entry!("Hitachi HCP", "HCP", "Hitachi Content Platform (HCP).", "hitachi hcp"),
    s3_entry!("Hetzner Object Storage", "Hetzner", "Hetzner Object Storage (S3).", "hetzner"),
    s3_entry!("Huawei Cloud OBS", "HuaweiOBS", "Huawei Object Storage Service.", "huawei obs"),
    s3_entry!("IBM COS S3", "IBMCOS", "IBM Cloud Object Storage S3.", "ibm cos"),
    s3_entry!("IDrive e2", "IDrive", "IDrive e2; access key ID + secret + region.", "idrive e2"),
    s3_entry!("Impossible Cloud", "ImpossibleCloud", "Impossible Cloud Object Storage.", "impossible cloud"),
    s3_entry!("Infomaniak Swiss Backup (S3)", "Infomaniak", "Infomaniak Swiss Backup S3 endpoint.", "infomaniak swiss backup s3"),
    s3_entry!("Intercolo Object Storage", "Intercolo", "Intercolo Object Storage.", "intercolo"),
    s3_entry!("IONOS Cloud", "IONOS", "IONOS Cloud Object Storage.", "ionos"),
    s3_entry!("Leviia Object Storage", "Leviia", "Leviia Object Storage (S3).", "leviia levia"),
    s3_entry!("Liara Object Storage", "Liara", "Liara Object Storage.", "liara"),
    s3_entry!("Linode Object Storage", "Linode", "Linode/Akamai Object Storage.", "linode akamai"),
    s3_entry!("Magalu Object Storage", "Magalu", "Magalu Cloud Object Storage.", "magalu magazine luiza"),
    s3_entry!("MEGA S4 Object Storage", "Mega", "MEGA S4 (S3-compatible), distinct from native MEGA.", "mega s4"),
    s3_entry!("Minio", "Minio", "MinIO S3 server; endpoint and keys.", "minio"),
    s3_entry!("Neon Object Storage", "Neon", "Neon Object Storage.", "neon"),
    s3_entry!("Netease NOS", "Netease", "Netease Object Storage (NOS).", "netease nos"),
    s3_entry!("Outscale", "Outscale", "OUTSCALE Object Storage (OOS).", "outscale oos"),
    s3_entry!("OVHcloud Object Storage", "OVHcloud", "OVHcloud Object Storage (S3-compatible).", "ovhcloud ovh s3"),
    s3_entry!("Petabox", "Petabox", "Petabox Object Storage.", "petabox"),
    s3_entry!("Qiniu Cloud Object Storage (Kodo)", "Qiniu", "Qiniu Kodo.", "qiniu kodo"),
    s3_entry!("Rabata Cloud Storage", "Rabata", "Rabata Cloud Storage.", "rabata"),
    s3_entry!("RackCorp Object Storage", "RackCorp", "RackCorp Object Storage.", "rackcorp"),
    s3_entry!("Rclone S3", "Rclone", "rclone's own S3 server.", "rclone s3 server"),
    s3_entry!("RelAix.Storage", "RelAix", "RelAix.Storage.", "relaix"),
    s3_entry!("Scaleway", "Scaleway", "Scaleway Object Storage.", "scaleway"),
    s3_entry!("Scality (RING / ARTESCA)", "Scality", "Scality RING / ARTESCA.", "scality ring artesca"),
    s3_entry!("Seagate Lyve Cloud", "LyveCloud", "Seagate Lyve Cloud.", "seagate lyve cloud"),
    s3_entry!("SeaweedFS", "SeaweedFS", "SeaweedFS S3 gateway.", "seaweedfs"),
    s3_entry!("Selectel Object Storage", "Selectel", "Selectel Object Storage.", "selectel"),
    s3_entry!("Servercore Object Storage", "Servercore", "Servercore Object Storage.", "servercore"),
    s3_entry!("Spectra Logic", "SpectraLogic", "Spectra Logic Black Pearl.", "spectra logic blackpearl"),
    s3_entry!("Storj (S3)", "Storj", "Storj S3-compatible gateway, distinct from native Storj.", "storj s3"),
    s3_entry!("Synology C2 Object Storage", "Synology", "Synology C2 Object Storage.", "synology c2"),
    s3_entry!("Tencent Cloud Object Storage (COS)", "TencentCOS", "Tencent Cloud COS.", "tencent cos"),
    s3_entry!("US3 Object Storage", "US3", "US3 Object Storage (UCloud).", "us3 ucloud"),
    s3_entry!("Wasabi", "Wasabi", "Wasabi Object Storage.", "wasabi"),
    s3_entry!("Zadara Object Storage", "Zadara", "Zadara Object Storage.", "zadara"),
    s3_entry!("Zata.ai", "Zata", "Zata S3-compatible gateway.", "zata"),
    s3_entry!("Zero Services (ZERO-Z3)", "ZeroServices", "Zero Services GmbH ZERO-Z3.", "zero services zero-z3"),
    CatalogEntry {
        display: "Amazon S3 (compatible)",
        backend: "s3",
        presets: &[],
        auth: AuthKind::S3,
        category: Category::S3,
        hint_url: "",
        hint_host: "",
        note: "Any S3-compatible endpoint; pick or type the Provider value.",
        keywords: "s3 compatible generic other endpoint",
    },

    // ---------------- Native OAuth
    entry!("Google Drive", "drive", &[("scope", "drive")], OAuth, Cloud, "https://console.cloud.google.com/apis/credentials", "", "Browser OAuth; optional custom client ID/secret presets.", "google drive gdrive"),
    entry!("Google Photos", "google photos", &[], OAuth, Cloud, "https://console.cloud.google.com/apis/credentials", "", "Browser OAuth via Google Photos API.", "google photos"),
    entry!("Google Cloud Storage", "google cloud storage", &[], OAuth, Cloud, "https://console.cloud.google.com/apis/credentials", "", "Native GCS OAuth backend (not S3 interop).", "google cloud storage gcs native"),
    entry!("Dropbox", "dropbox", &[], OAuth, Cloud, "https://www.dropbox.com/developers/apps", "", "Browser OAuth; rclone has its own app or use your own.", "dropbox"),
    entry!("Box", "box", &[], OAuth, Cloud, "https://app.box.com/developers/console", "", "Browser OAuth.", "box"),
    entry!("Microsoft OneDrive", "onedrive", &[], OAuth, Cloud, "https://portal.azure.com/#blade/Microsoft_AAD_RegisteredApps/ApplicationsListBlade", "", "Browser OAuth via Microsoft account/app registration.", "onedrive microsoft one drive"),
    entry!("pCloud", "pcloud", &[], OAuth, Cloud, "https://docs.pcloud.com/", "", "Browser OAuth; region auto-detected.", "pcloud"),
    entry!("Yandex Disk", "yandex", &[], OAuth, Cloud, "https://oauth.yandex.com/", "", "Browser OAuth.", "yandex disk"),
    entry!("Mail.ru Cloud", "mailru", &[], OAuth, Cloud, "", "", "Browser OAuth.", "mailru mail.ru"),
    entry!("Jottacloud", "jottacloud", &[], OAuth, Cloud, "https://www.jottacloud.com/", "", "Browser OAuth.", "jottacloud"),
    entry!("HiDrive", "hidrive", &[], OAuth, Cloud, "https://developer.hidrive.com/", "", "Browser OAuth (STRATO HiDrive).", "hidrive strato"),
    entry!("Huawei Drive", "huaweidrive", &[], OAuth, Cloud, "", "", "Browser OAuth (Huawei Cloud Drive).", "huawei drive"),
    entry!("kDrive", "kdrive", &[], OAuth, Cloud, "https://manager.infomaniak.com/", "", "Browser OAuth (Infomaniak kDrive).", "kdrive infomaniak"),
    entry!("Citrix ShareFile", "sharefile", &[], OAuth, Cloud, "", "", "Browser OAuth.", "sharefile citrix"),
    entry!("premiumize.me", "premiumizeme", &[], OAuth, Cloud, "https://www.premiumize.me/", "", "Browser OAuth.", "premiumize premiumizeme"),
    entry!("put.io", "putio", &[], OAuth, Cloud, "https://put.io/", "", "Browser OAuth.", "putio put.io"),
    entry!("Zoho WorkDrive", "zoho", &[], OAuth, Cloud, "https://api-console.zoho.com/", "", "Browser OAuth (region selected by endpoint).", "zoho workdrive"),

    // ---------------- Native, non-OAuth
    entry!("Backblaze B2", "b2", &[], ApiKey, Cloud, "https://www.backblaze.com/account/app-keys", "", "Application key ID + application key.", "backblaze b2"),
    entry!("MEGA", "mega", &[], Password, Cloud, "", "", "Account email + password (2FA/session ID optional).", "mega native"),
    entry!("PikPak", "pikpak", &[], Password, Cloud, "https://mypikpak.com/", "", "Account email + password (or device/captcha tokens).", "pikpak"),
    entry!("Proton Drive", "protondrive", &[], Password, Cloud, "https://proton.me/drive", "", "Proton username + password; 2FA keys optional.", "proton proton drive"),
    entry!("Seafile", "seafile", &[], Password, Cloud, "", "", "Server URL + user + password (or library key / auth token).", "seafile"),
    entry!("1Fichier", "fichier", &[], ApiKey, Cloud, "https://1fichier.com/", "", "API key; optional shared folder / file password.", "1fichier fichier"),
    entry!("Akamai Netstorage", "netstorage", &[], Password, Cloud, "", "", "Host + account + secret (shared key).", "akamai netstorage"),
    entry!("Cloudinary", "cloudinary", &[], ApiKey, Cloud, "https://cloudinary.com/console", "", "Cloud name + API key + API secret.", "cloudinary"),
    entry!("dosya.dev", "dosya", &[], ApiKey, Cloud, "https://dosya.dev/", "", "API key; workspace ID optional.", "dosya dosya.dev"),
    entry!("Drime", "drime", &[], ApiKey, Cloud, "", "", "Access token (bearer).", "drime"),
    entry!("FileLu", "filelu", &[], ApiKey, Cloud, "https://filelu.com/", "", "API key.", "filelu native"),
    entry!("Filen", "filen", &[], Password, Cloud, "https://filen.io/", "", "Email + password (+ API key / 2FA).", "filen"),
    entry!("Files.com", "filescom", &[], Password, Cloud, "", "", "Site + username + password (or API key).", "files.com filescom"),
    entry!("GoFile", "gofile", &[], ApiKey, Cloud, "https://gofile.io/", "", "Access token (or account ID).", "gofile"),
    entry!("ImageKit", "imagekit", &[], ApiKey, Cloud, "", "", "Endpoint + public key + private key.", "imagekit"),
    entry!("Internet Archive", "internetarchive", &[], ApiKey, Cloud, "https://archive.org/account/s3.php", "", "S3-style access key ID + secret.", "internet archive archive.org"),
    entry!("Internxt", "internxt", &[], Password, Cloud, "https://internxt.com/", "", "Email + password; mnemonic/token optional.", "internxt"),
    entry!("Linkbox", "linkbox", &[], Password, Cloud, "", "", "Token + email + password (or web token).", "linkbox"),
    entry!("OpenDrive", "opendrive", &[], Password, Cloud, "https://www.opendrive.com/", "", "Username + password.", "opendrive"),
    entry!("Oracle Object Storage", "oracleobjectstorage", &[], ApiKey, Cloud, "", "", "Oracle Cloud object storage (namespace, region, credentials/config file).", "oracle oracle cloud object storage"),
    entry!("Pixeldrain", "pixeldrain", &[], ApiKey, Cloud, "https://pixeldrain.com/", "", "API key.", "pixeldrain"),
    entry!("QingStor", "qingstor", &[], ApiKey, Cloud, "", "", "Access key ID + secret (+ endpoint/zone).", "qingstor"),
    entry!("Quatrix", "quatrix", &[], ApiKey, Cloud, "", "", "API key + host.", "quatrix"),
    entry!("Shade", "shade", &[], ApiKey, Cloud, "", "", "Drive ID + API key.", "shade"),
    entry!("Storj", "storj", &[], ApiKey, Cloud, "https://storj.io/", "", "Access grant (or satellite + API key + passphrase).", "storj native decentralized"),
    entry!("SugarSync", "sugarsync", &[], ApiKey, Cloud, "", "", "App ID + access key + private access key.", "sugarsync"),
    entry!("Uloz.to", "ulozto", &[], Password, Cloud, "", "", "App token + username + password.", "ulozto uloz.to"),
    entry!("Microsoft Azure Blob Storage", "azureblob", &[], ApiKey, Cloud, "", "", "Account name + key (or SAS URL / connection string / AD).", "azure blob azureblob microsoft"),
    entry!("Microsoft Azure Files Storage", "azurefiles", &[], ApiKey, Cloud, "", "", "Account name + key + share name (or SAS / AD).", "azure files azurefiles microsoft"),

    // ---------------- Protocol backends and variants
    entry!("SFTP", "sftp", &[], Password, Protocol, "", "", "SSH/SFTP server: host, user, port 22, password or key file.", "sftp ssh"),
    entry!("FTP", "ftp", &[], Password, Protocol, "", "", "FTP/FTPS: host, user, pass, optional TLS flags.", "ftp ftps"),
    entry!("SMB / CIFS", "smb", &[], Password, Protocol, "", "", "Windows/Samba share: host, user, pass, domain.", "smb cifs samba"),
    entry!("WebDAV", "webdav", &[], Password, Protocol, "https://example.com/dav/", "", "WebDAV URL + user + password (or vendor preset).", "webdav dav"),
    entry!("HTTP", "http", &[], Special, Protocol, "https://example.com/", "", "Read-only HTTP directory listing or single URL.", "http web url"),
    entry!("HDFS", "hdfs", &[], Password, Protocol, "", "", "Hadoop namenode + optional user.", "hdfs hadoop"),
    entry!("OpenStack Swift", "swift", &[], Password, Protocol, "", "", "OpenStack Swift auth URL + user/key or application credentials.", "swift openstack"),
    entry!("Nextcloud", "webdav", &[("vendor", "nextcloud")], Password, Protocol, "https://<host>/remote.php/dav/files/USERNAME/", "", "Use an app password rather than the login password.", "nextcloud webdav"),
    entry!("ownCloud", "webdav", &[("vendor", "owncloud")], Password, Protocol, "https://<host>/remote.php/dav/files/USERNAME/", "", "Use an app password.", "owncloud webdav"),
    entry!("Fastmail Files", "webdav", &[("vendor", "fastmail")], Password, Protocol, "https://webdav.fastmail.com/", "", "Use a Fastmail app password.", "fastmail files webdav"),
    entry!("Leviia Next", "webdav", &[("vendor", "nextcloud")], Password, Protocol, "https://cloud.leviia.com/remote.php/dav/files/USERNAME/", "", "Use an app password.", "leviia next webdav"),
    entry!("Siimply by Leviia", "webdav", &[("vendor", "nextcloud")], Password, Protocol, "https://drive.siimply.cloud/remote.php/dav/files/USERNAME/", "", "Use an app password.", "siimply leviia webdav"),
    entry!("OVHcloud Object Storage (Swift)", "swift", &[("auth", "https://auth.cloud.ovh.net/v3")], Password, Protocol, "", "", "Identity v3 auth preset; set user, key, region.", "ovhcloud ovh swift openstack"),
    entry!("Rackspace Cloud Files", "swift", &[("auth", "https://auth.api.rackspacecloud.com/v1.0")], Password, Protocol, "", "", "US v1.0 auth preset; user + key.", "rackspace cloud files swift"),
    entry!("Memset Memstore", "swift", &[("auth", "https://auth.storage.memset.com/v1.0")], Password, Protocol, "", "", "v1.0 auth preset; user + key.", "memset memstore swift"),
    entry!("Blomp Cloud Storage", "swift", &[("auth", "https://authenticate.ain.net")], Password, Protocol, "", "", "Auth preset; user + key.", "blomp swift"),
    entry!("Infomaniak Swiss Backup (Swift)", "swift", &[("auth", "https://swiss-backup01.infomaniak.com/identity/v3")], Password, Protocol, "", "", "Identity v3 auth preset; user + key.", "infomaniak swiss backup swift"),
    entry!("Hetzner Storage Box", "sftp", &[("port", "23")], Password, Protocol, "", "<account>.your-storagebox.de", "Port 23 preset; user uXXXXXX; key file or password.", "hetzner storage box sftp"),
    entry!("rsync.net", "sftp", &[], Password, Protocol, "", "rsync.net", "Host preset; user + key file or password.", "rsync.net rsync sftp"),
    entry!("Digi Storage", "koofr", &[("provider", "digistorage")], Password, Protocol, "", "", "Koofr-compatible backend with Digi Storage provider preset: user + password.", "digi storage digistorage koofr"),
    entry!("Koofr", "koofr", &[("provider", "koofr")], Password, Protocol, "https://app.koofr.net/", "", "User + password (app password).", "koofr"),
    entry!("The local filesystem", "local", &[], Special, Local, "", "", "Mounts a local folder as a drive; no credentials.", "local filesystem disk folder"),
    entry!("Memory", "memory", &[], Special, Local, "", "", "In-memory volume for testing; data is lost on unmount.", "memory ram test"),

    // ---------------- rclone-extra backends
    entry!("Alist", "alist", &[], Password, Extra, "", "", "rclone-extra backend: AList URL + username/password.", "alist extra"),
    entry!("Alldebrid", "alldebrid", &[], ApiKey, Extra, "https://alldebrid.com/", "", "rclone-extra backend: API key.", "alldebrid extra"),
    entry!("Teldrive", "teldrive", &[], ApiKey, Extra, "", "", "rclone-extra backend: API host + API key.", "teldrive telegram extra"),
    entry!("Terabox", "terabox", &[], ApiKey, Extra, "", "", "rclone-extra backend: needs a browser cookie value, not an API key.", "terabox extra cookie"),

    // ---------------- Virtual wrappers
    entry!("Alias", "alias", &[], Virtual, Virtual, "", "", "Virtual: points at another remote or path.", "alias virtual"),
    entry!("Archive", "archive", &[], Virtual, Virtual, "", "", "Virtual: exposes archives as folders.", "archive virtual"),
    entry!("Cache", "cache", &[], Virtual, Virtual, "", "", "Virtual: local cache layer in front of a remote.", "cache virtual"),
    entry!("Chunker", "chunker", &[], Virtual, Virtual, "", "", "Virtual: splits large files into chunks.", "chunker virtual"),
    entry!("Combine", "combine", &[], Virtual, Virtual, "", "", "Virtual: unions directories from several remotes.", "combine virtual"),
    entry!("Compress", "compress", &[], Virtual, Virtual, "", "", "Virtual: transparent compression wrapper.", "compress virtual"),
    entry!("Crypt", "crypt", &[], Virtual, Virtual, "https://rclone.org/crypt/", "", "Virtual: client-side encryption wrapper.", "crypt encryption virtual"),
    entry!("Hasher", "hasher", &[], Virtual, Virtual, "", "", "Virtual: adds checksums to remotes lacking them.", "hasher virtual"),
    entry!("Union", "union", &[], Virtual, Virtual, "", "", "Virtual: merges several remotes into one.", "union virtual"),

    // ---------------- Remaining rclone-extra backends not brand-listed
    entry!("DOI", "doi", &[], Special, Other, "", "", "rclone-extra: Digital Object Identifier resolver (read-only metadata).", "doi digital object identifier"),
    entry!("FileFabric", "filefabric", &[], Special, Other, "", "", "FileFabric remote: URL + token or root folder ID.", "filefabric"),
    entry!("iCloud Drive", "iclouddrive", &[], Password, Other, "", "", "Apple ID + password (+ trust token/cookies).", "icloud drive apple"),
    entry!("Sia", "sia", &[], Password, Other, "", "", "Sia node: API URL + API password.", "sia decentralized"),
    entry!("Tardigrade", "tardigrade", &[], ApiKey, Other, "", "", "Legacy Storj DCS backend: access grant or API key.", "tardigrade storj"),
];

// ---------------------------------------------------------------- picker helpers

/// Category chips shown above the provider list.
pub const CATEGORY_CHIPS: &[&str] = &[
    "All", "OAuth", "S3", "Password", "API key", "Special", "Extra", "Virtual",
];

static ALL_ENTRIES: OnceLock<Vec<CatalogEntry>> = OnceLock::new();

/// Curated catalog plus an auto entry for every bundled backend that CATALOG
/// does not mention yet. Backend names are unique; entries keep CATALOG order
/// first, then extras sorted by backend name.
pub fn catalog_entries() -> &'static [CatalogEntry] {
    ALL_ENTRIES.get_or_init(|| {
        let mut all: Vec<CatalogEntry> = CATALOG.to_vec();
        let mut referenced: Vec<String> = all.iter().map(|e| e.backend.to_ascii_lowercase()).collect();
        for p in db().providers.iter() {
            if referenced.iter().any(|b| b == &p.name.to_ascii_lowercase()) {
                continue;
            }
            referenced.push(p.name.to_ascii_lowercase());
            let name: &'static str = Box::leak(p.name.clone().into_boxed_str());
            let note_text = if p.description.trim().is_empty() {
                format!("rclone-extra backend: {}", p.name)
            } else {
                format!("rclone-extra backend: {}", p.description.trim())
            };
            let note: &'static str = Box::leak(note_text.into_boxed_str());
            let auth = if provider_has_oauth(p) {
                AuthKind::OAuth
            } else if p.options.iter().any(|o| o.name == "pass" || o.name == "password") {
                AuthKind::Password
            } else if p.options.iter().any(|o| o.name == "key" || o.name == "api_key" || o.name == "token") {
                AuthKind::ApiKey
            } else {
                AuthKind::Special
            };
            all.push(CatalogEntry {
                display: name,
                backend: name,
                presets: &[],
                auth,
                category: Category::Other,
                hint_url: "",
                hint_host: "",
                note,
                keywords: name,
            });
        }
        all
    })
}

/// Lowercase alnum/_/- slug usable as an rclone remote name.
pub fn slugify(s: &str) -> String {
    s.chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() {
                Some(c.to_ascii_lowercase())
            } else if c == '_' || c == '-' {
                Some(c)
            } else {
                None
            }
        })
        .collect()
}

/// Suggested remote name for a catalog entry.
pub fn entry_slug(entry: &CatalogEntry) -> String {
    let s = slugify(entry.display);
    if !s.is_empty() {
        return s;
    }
    let s = slugify(entry.backend);
    if !s.is_empty() {
        s
    } else {
        "remote".to_string()
    }
}

/// Provider picker filter: category chip label plus free-text search across
/// display name, backend, keywords and note.
pub fn matches_filter(entry: &CatalogEntry, search: &str, category: &str) -> bool {
    let cat_ok = match category.trim() {
        "" | "All" => true,
        "OAuth" => entry.auth == AuthKind::OAuth,
        "S3" => entry.auth == AuthKind::S3,
        "Password" => entry.auth == AuthKind::Password,
        "API key" => entry.auth == AuthKind::ApiKey,
        "Special" => entry.auth == AuthKind::Special,
        "Extra" => entry.category == Category::Extra,
        "Virtual" => entry.category == Category::Virtual || entry.auth == AuthKind::Virtual,
        other => entry.category.label().eq_ignore_ascii_case(other),
    };
    if !cat_ok {
        return false;
    }
    let q = search.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let hay = format!(
        "{} {} {} {}",
        entry.display, entry.backend, entry.keywords, entry.note
    )
    .to_ascii_lowercase();
    hay.contains(&q)
}

// ---------------------------------------------------------------- dynamic fields

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FieldSpec {
    pub name: String,
    pub help: String,
    pub option_type: String,
    pub default: String,
    pub value: String,
    pub required: bool,
    pub is_password: bool,
    pub sensitive: bool,
    pub advanced: bool,
    pub exclusive: bool,
    /// Option is fixed by the catalog preset (not user-editable).
    pub from_preset: bool,
    pub examples: Vec<Example>,
}

#[allow(dead_code)]
impl FieldSpec {
    pub fn is_secret(&self) -> bool {
        self.is_password || self.sensitive
    }
}

/// Build the ordered, gated, deduplicated field list for a backend.
///
/// * `values` holds the user's current entries (option name -> value).
/// * `presets` (option name -> value) override `values` and are marked
///   `from_preset`.
/// * The gate value is the effective `provider` option value; options carrying
///   a `Provider` gate are only included when it matches.
/// * Options with `Hide != 0` are dropped; `advanced`/`exclusive` stay as flags.
/// * Duplicate option names (e.g. koofr's three `password` entries) keep the
///   first entry whose gate matched.
pub fn build_fields(
    provider: &Provider,
    presets: &[(&str, &str)],
    values: &BTreeMap<String, String>,
) -> Vec<FieldSpec> {
    let mut effective = values.clone();
    for (k, v) in presets {
        effective.insert((*k).to_string(), (*v).to_string());
    }
    let gate_value = effective
        .get("provider")
        .cloned()
        .or_else(|| provider.option("provider").map(|o| o.default_text()))
        .unwrap_or_default();

    let mut out: Vec<FieldSpec> = Vec::new();
    for opt in &provider.options {
        if opt.name.is_empty() || opt.is_hidden() {
            continue;
        }
        if out.iter().any(|f| f.name == opt.name) {
            continue;
        }
        if let Some(gate) = opt.provider.as_deref() {
            let gate = gate.trim();
            if !gate.is_empty()
                && !gate
                    .split(',')
                    .any(|g| g.trim().eq_ignore_ascii_case(gate_value.trim()))
            {
                continue;
            }
        }
        let from_preset = presets.iter().any(|(k, _)| *k == opt.name);
        let value = if from_preset {
            effective.get(&opt.name).cloned().unwrap_or_default()
        } else {
            values
                .get(&opt.name)
                .cloned()
                .unwrap_or_else(|| opt.default_text())
        };
        let mut seen_ex = BTreeMap::new();
        let examples: Vec<Example> = opt
            .examples
            .iter()
            .filter(|ex| match ex.provider.as_deref() {
                Some(g) if !g.is_empty() => g.eq_ignore_ascii_case(gate_value.trim()),
                _ => true,
            })
            .filter(|ex| seen_ex.insert(ex.value.clone(), ()).is_none())
            .cloned()
            .collect();
        out.push(FieldSpec {
            name: opt.name.clone(),
            help: opt.help.clone(),
            option_type: opt.option_type.clone(),
            default: opt.default_text(),
            value,
            required: opt.required,
            is_password: opt.is_password,
            sensitive: opt.sensitive,
            advanced: opt.advanced,
            exclusive: opt.exclusive,
            from_preset,
            examples,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field<'a>(fields: &'a [FieldSpec], name: &str) -> Option<&'a FieldSpec> {
        fields.iter().find(|f| f.name == name)
    }

    #[test]
    fn db_parses_all_providers() {
        let d = db();
        assert_eq!(d.providers.len(), 75, "expected 75 rclone-extra providers");
        for name in ["drive", "s3", "sftp", "webdav", "local", "terabox", "alist", "alldebrid", "teldrive"] {
            assert!(backend(name).is_some(), "missing backend {}", name);
        }
    }

    #[test]
    fn backend_lookup_is_case_insensitive_and_ordered() {
        assert_eq!(backend("DRIVE").map(|p| p.name.as_str()), Some("drive"));
        assert_eq!(backend("google photos").map(|p| p.name.as_str()), Some("google photos"));
        assert!(backend("no-such-backend").is_none());
        assert!(backend("  ").is_none());
        let names = backends();
        assert_eq!(names.len(), 75);
        assert!(names.windows(2).all(|w| w[0].name.to_ascii_lowercase() <= w[1].name.to_ascii_lowercase()));
    }

    #[test]
    fn every_catalog_backend_exists() {
        for e in CATALOG {
            assert!(backend(e.backend).is_some(), "{} -> missing backend '{}'", e.display, e.backend);
        }
    }

    #[test]
    fn catalog_displays_are_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for e in CATALOG {
            assert!(seen.insert(e.display.to_ascii_lowercase()), "duplicate display {}", e.display);
        }
    }

    #[test]
    fn s3_presets_match_provider_examples_exactly() {
        let s3 = backend("s3").expect("s3");
        let examples: Vec<&str> = s3
            .option("provider")
            .map(|o| o.examples.iter().map(|e| e.value.as_str()).collect())
            .unwrap_or_default();
        let mut count = 0;
        for e in CATALOG.iter().filter(|e| e.category == Category::S3) {
            assert_eq!(e.backend, "s3", "{}", e.display);
            for (k, v) in e.presets {
                assert_eq!(*k, "provider", "{} preset key", e.display);
                assert!(
                    examples.iter().any(|ex| ex.eq_ignore_ascii_case(v)),
                    "{} uses '{}' which is not an s3 provider Example",
                    e.display,
                    v
                );
                count += 1;
            }
        }
        assert_eq!(count, 57, "51 requested brands + 6 extra S3 entries; generic S3 has no preset");
        assert_eq!(examples.len(), 58);
        // Every non-Other s3 example is represented by a catalog entry.
        for ex in &examples {
            if *ex == "Other" {
                continue;
            }
            assert!(
                CATALOG.iter().any(|e| e.category == Category::S3 && e.presets.iter().any(|(_, v)| v == ex)),
                "s3 example '{}' not covered by catalog",
                ex
            );
        }
    }

    #[test]
    fn all_requested_brands_are_listed() {
        let required = [
            // S3 family
            "Amazon S3", "Alibaba Cloud OSS", "ArvanCloud AOS", "Autonomys Auto Drive",
            "Bizfly Cloud Simple Storage", "Ceph", "China Mobile Ecloud EOS", "Clever Cloud Cellar",
            "Cloudflare R2", "Cubbit DS3", "DigitalOcean Spaces", "Dreamhost", "Exaba",
            "Fastly Object Storage", "FlashBlade", "Hetzner Object Storage", "Hitachi HCP",
            "Huawei Cloud OBS", "IBM COS S3", "Impossible Cloud", "Infomaniak Swiss Backup (S3)",
            "Intercolo Object Storage", "IONOS Cloud", "Leviia Object Storage", "Liara Object Storage",
            "Linode Object Storage", "Magalu Object Storage", "MEGA S4 Object Storage", "Minio",
            "Neon Object Storage", "Outscale", "OVHcloud Object Storage", "Petabox",
            "Qiniu Cloud Object Storage (Kodo)", "Rabata Cloud Storage", "RackCorp Object Storage",
            "RelAix.Storage", "Scaleway", "Scality (RING / ARTESCA)", "Seagate Lyve Cloud",
            "SeaweedFS", "Selectel Object Storage", "Servercore Object Storage", "Spectra Logic",
            "Synology C2 Object Storage", "Tencent Cloud Object Storage (COS)", "US3 Object Storage",
            "Wasabi", "Zadara Object Storage", "Zero Services (ZERO-Z3)", "Zata.ai",
            "Amazon S3 (compatible)", "Google Cloud Storage (S3)", "FileLu S5 (S3)", "Storj (S3)",
            "IDrive e2", "Netease NOS", "Rclone S3",
            // OAuth
            "Google Drive", "Google Photos", "Google Cloud Storage", "Dropbox", "Box",
            "Microsoft OneDrive", "pCloud", "Yandex Disk", "Mail.ru Cloud", "Jottacloud",
            "HiDrive", "Huawei Drive", "kDrive", "Citrix ShareFile", "premiumize.me", "put.io",
            "Zoho WorkDrive",
            // Native other
            "Backblaze B2", "MEGA", "PikPak", "Proton Drive", "Seafile", "1Fichier",
            "Akamai Netstorage", "Cloudinary", "dosya.dev", "Drime", "FileLu", "Filen",
            "Files.com", "GoFile", "ImageKit", "Internet Archive", "Internxt", "Linkbox",
            "OpenDrive", "Oracle Object Storage", "Pixeldrain", "QingStor", "Quatrix", "Shade",
            "Storj", "SugarSync", "Uloz.to", "Microsoft Azure Blob Storage",
            "Microsoft Azure Files Storage",
            // Protocol
            "SFTP", "FTP", "SMB / CIFS", "WebDAV", "HTTP", "HDFS", "OpenStack Swift",
            "Nextcloud", "ownCloud", "Fastmail Files", "Leviia Next", "Siimply by Leviia",
            "OVHcloud Object Storage (Swift)", "Rackspace Cloud Files", "Memset Memstore",
            "Blomp Cloud Storage", "Infomaniak Swiss Backup (Swift)", "Hetzner Storage Box",
            "rsync.net", "Digi Storage", "Koofr", "The local filesystem", "Memory",
            // Extra
            "Alist", "Alldebrid", "Teldrive", "Terabox",
            // Virtual
            "Alias", "Archive", "Cache", "Chunker", "Combine", "Compress", "Crypt", "Hasher",
            "Union",
        ];
        for name in required {
            assert!(
                CATALOG.iter().any(|e| e.display == name),
                "requested brand missing from catalog: {}",
                name
            );
        }
        assert!(required.len() >= 130);
    }

    #[test]
    fn catalog_presets_are_sane_per_category() {
        for e in CATALOG {
            match e.category {
                Category::S3 => assert_eq!(e.auth, AuthKind::S3, "{}", e.display),
                Category::Virtual => assert_eq!(e.auth, AuthKind::Virtual, "{}", e.display),
                Category::Extra => assert!(e.backend != "s3", "{}", e.display),
                _ => {}
            }
            assert!(!e.keywords.is_empty(), "{} has no keywords", e.display);
            for (k, v) in e.presets {
                assert!(!k.is_empty() && !v.is_empty(), "{} has empty preset", e.display);
            }
        }
        // WebDAV / Swift / SFTP / Koofr variants carry their presets.
        let find = |d: &str| CATALOG.iter().find(|e| e.display == d).expect(d);
        assert_eq!(find("Nextcloud").presets, &[("vendor", "nextcloud")]);
        assert!(find("Fastmail Files").hint_url.contains("webdav.fastmail.com"));
        assert_eq!(find("Hetzner Storage Box").presets, &[("port", "23")]);
        assert_eq!(find("Digi Storage").presets, &[("provider", "digistorage")]);
        assert_eq!(find("Koofr").presets, &[("provider", "koofr")]);
        assert_eq!(find("OVHcloud Object Storage (Swift)").presets, &[("auth", "https://auth.cloud.ovh.net/v3")]);
        assert_eq!(find("Infomaniak Swiss Backup (Swift)").presets, &[("auth", "https://swiss-backup01.infomaniak.com/identity/v3")]);
        assert_eq!(find("Google Drive").presets, &[("scope", "drive")]);
        assert_eq!(find("Blomp Cloud Storage").presets, &[("auth", "https://authenticate.ain.net")]);
        assert_eq!(find("Rackspace Cloud Files").presets, &[("auth", "https://auth.api.rackspacecloud.com/v1.0")]);
        assert_eq!(find("Memset Memstore").presets, &[("auth", "https://auth.storage.memset.com/v1.0")]);
    }

    #[test]
    fn oauth_inference_matches_17_providers() {
        let mut oauth: Vec<&str> = db()
            .providers
            .iter()
            .filter(|p| provider_has_oauth(p))
            .map(|p| p.name.as_str())
            .collect();
        oauth.sort();
        assert_eq!(oauth.len(), 17, "oauth providers: {:?}", oauth);
        for name in [
            "drive", "dropbox", "box", "onedrive", "pcloud", "yandex", "mailru", "jottacloud",
            "hidrive", "huaweidrive", "kdrive", "sharefile", "premiumizeme", "putio", "zoho",
            "google photos", "google cloud storage",
        ] {
            assert!(is_oauth_backend(name), "{} should be OAuth by options", name);
        }
        for name in ["internxt", "sugarsync", "b2", "s3", "sftp", "terabox", "alist", "teldrive", "alldebrid", "koofr"] {
            assert!(!is_oauth_backend(name), "{} should not be OAuth by options", name);
        }
        // Catalog agrees with option inference for OAuth entries.
        for e in CATALOG.iter().filter(|e| e.auth == AuthKind::OAuth) {
            assert!(is_oauth_backend(e.backend), "{} marked OAuth but backend lacks token/client_id/auth_url", e.display);
        }
    }

    #[test]
    fn auth_and_category_labels() {
        assert_eq!(AuthKind::OAuth.label(), "OAuth");
        assert_eq!(AuthKind::S3.label(), "S3 key");
        assert_eq!(AuthKind::Password.label(), "Password");
        assert_eq!(AuthKind::ApiKey.label(), "API key/token");
        assert_eq!(AuthKind::Special.label(), "Special");
        assert_eq!(AuthKind::Virtual.label(), "Virtual");
        assert_eq!(AuthKind::OAuth.as_str(), "oauth");
        assert_eq!(AuthKind::ApiKey.as_str(), "apikey");
        for c in [Category::Cloud, Category::S3, Category::Protocol, Category::Extra, Category::Local, Category::Virtual, Category::Other] {
            assert!(!c.label().is_empty());
        }
    }

    #[test]
    fn build_fields_koofr_digistorage_gates_and_dedupes() {
        let koofr = backend("koofr").expect("koofr");
        let fields = build_fields(koofr, &[("provider", "digistorage")], &BTreeMap::new());
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["provider", "mountid", "setmtime", "user", "password", "encoding", "description"]);
        assert_eq!(fields.iter().filter(|f| f.name == "password").count(), 1);
        // endpoint is gated to provider=other, so it must not appear.
        assert!(field(&fields, "endpoint").is_none());
        let prov = field(&fields, "provider").unwrap();
        assert!(prov.from_preset);
        assert_eq!(prov.value, "digistorage");

        // Without the preset, the un-gated provider option lists its examples.
        let plain = build_fields(koofr, &[], &BTreeMap::new());
        let prov = field(&plain, "provider").unwrap();
        assert!(!prov.from_preset);
        let ex: Vec<&str> = prov.examples.iter().map(|e| e.value.as_str()).collect();
        assert_eq!(ex, vec!["koofr", "digistorage", "other"]);
        assert!(field(&plain, "password").is_none(), "gated passwords need a provider value");
    }

    #[test]
    fn build_fields_koofr_other_shows_endpoint() {
        let koofr = backend("koofr").expect("koofr");
        let fields = build_fields(koofr, &[("provider", "other")], &BTreeMap::new());
        assert!(field(&fields, "endpoint").is_some());
        assert_eq!(fields.iter().filter(|f| f.name == "password").count(), 1);
    }

    #[test]
    fn build_fields_s3_cloudflare_gates() {
        let s3 = backend("s3").expect("s3");
        let fields = build_fields(s3, &[("provider", "Cloudflare")], &BTreeMap::new());
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        // Cloudflare is in region's gate list, so region stays visible.
        assert!(names.contains(&"region"));
        assert!(names.contains(&"endpoint"));
        assert!(names.contains(&"access_key_id"));
        assert!(names.contains(&"secret_access_key"));
        // AWS-only and other-provider-gated options are hidden.
        assert!(!names.contains(&"requester_pays"));
        assert!(!names.contains(&"ibm_api_key"));
        assert!(!names.contains(&"sse_customer_key"));
        // Hidden options (Hide != 0) are dropped even when their gate matches.
        assert!(!names.contains(&"sts_endpoint"));
        assert!(names.iter().filter(|n| **n == "provider").count() == 1);
        // Cloudflare's provider example is still listed on the provider field.
        let prov = field(&fields, "provider").unwrap();
        assert!(prov.from_preset);
        assert_eq!(prov.value, "Cloudflare");
    }

    #[test]
    fn build_fields_drive_marks_presets_and_filters_hidden() {
        let drive = backend("drive").expect("drive");
        let fields = build_fields(drive, &[("scope", "drive")], &BTreeMap::new());
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        for n in ["client_id", "client_secret", "token", "auth_url", "scope", "root_folder_id"] {
            assert!(names.contains(&n), "drive field {} missing", n);
        }
        // Hide != 0 options are dropped.
        for n in ["service_account_credentials", "team_drive", "formats", "alternate_export", "size_as_quota"] {
            assert!(!names.contains(&n), "hidden drive field {} leaked", n);
        }
        let scope = field(&fields, "scope").unwrap();
        assert!(scope.from_preset);
        assert_eq!(scope.value, "drive");
        let secret = field(&fields, "client_secret").unwrap();
        assert!(secret.is_secret());
        assert!(!secret.is_password);
        assert!(secret.sensitive);
        let cid = field(&fields, "client_id").unwrap();
        assert!(!cid.from_preset);
        assert_eq!(cid.value, "");
    }

    #[test]
    fn build_fields_uses_values_and_defaults() {
        let sftp = backend("sftp").expect("sftp");
        let mut vals = BTreeMap::new();
        vals.insert("host".to_string(), "example.org".to_string());
        let fields = build_fields(sftp, &[], &vals);
        let host = field(&fields, "host").unwrap();
        assert_eq!(host.value, "example.org");
        assert!(host.required);
        let port = field(&fields, "port").unwrap();
        assert_eq!(port.value, "22");
        assert_eq!(port.option_type, "int");
        // sftp.known_hosts_file has Examples gated to nothing -> present.
        let kh = field(&fields, "known_hosts_file").unwrap();
        assert_eq!(kh.examples.first().map(|e| e.value.as_str()), Some("~/.ssh/known_hosts"));
        // No duplicate option names.
        let mut uniq = std::collections::BTreeSet::new();
        for f in &fields {
            assert!(uniq.insert(f.name.clone()), "duplicate field {}", f.name);
        }
    }

    #[test]
    fn build_fields_s3_aws_keeps_aws_gates() {
        let s3 = backend("s3").expect("s3");
        let fields = build_fields(s3, &[("provider", "AWS")], &BTreeMap::new());
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"requester_pays"));
        assert!(names.contains(&"use_accelerate_endpoint"));
        assert!(names.contains(&"sse_customer_key"));
        assert!(!names.contains(&"ibm_api_key"));
        // Hide=3 option dropped.
        assert!(!names.contains(&"sts_endpoint"));
    }

    #[test]
    fn catalog_entries_covers_every_bundled_backend() {
        let all = catalog_entries();
        assert!(all.len() >= CATALOG.len());
        for p in db().providers.iter() {
            assert!(
                all.iter().any(|e| e.backend.eq_ignore_ascii_case(&p.name)),
                "bundled backend '{}' missing from catalog_entries()",
                p.name
            );
        }
        for e in all {
            assert!(!e.display.trim().is_empty(), "empty display for {}", e.backend);
            assert!(!entry_slug(e).is_empty(), "empty slug for {}", e.display);
        }
        // Stable cache.
        assert!(std::ptr::eq(all, catalog_entries()));
    }

    #[test]
    fn slugify_rules_keep_only_lowercase_alnum_underscore_hyphen() {
        assert_eq!(slugify("Google Drive"), "googledrive");
        assert_eq!(slugify("SMB / CIFS"), "smbcifs");
        assert_eq!(slugify("FileLu S5 (S3)"), "filelus5s3");
        assert_eq!(slugify("Zero Services (ZERO-Z3)"), "zeroserviceszero-z3");
        assert_eq!(slugify("dosya.dev"), "dosyadev");
        assert_eq!(slugify("###"), "");
        let all = catalog_entries();
        let gd = all.iter().find(|e| e.display == "Google Drive").unwrap();
        assert_eq!(entry_slug(gd), "googledrive");
        let s3 = all.iter().find(|e| e.display == "Amazon S3 (compatible)").unwrap();
        assert_eq!(entry_slug(s3), "amazons3compatible");
        for e in all {
            let slug = entry_slug(e);
            assert!(
                slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'),
                "bad slug '{}' for {}",
                slug,
                e.display
            );
        }
    }

    #[test]
    fn picker_filter_matches_search_and_category_chips() {
        assert_eq!(
            CATEGORY_CHIPS,
            &["All", "OAuth", "S3", "Password", "API key", "Special", "Extra", "Virtual"]
        );
        let all = catalog_entries();
        let find = |d: &str| all.iter().find(|e| e.display == d).expect(d);
        let gd = find("Google Drive");
        assert!(matches_filter(gd, "", "All"));
        assert!(matches_filter(gd, "gdrive", "All"));
        assert!(matches_filter(gd, "GOOGLE", "OAuth"));
        assert!(!matches_filter(gd, "google", "S3"));
        let aws = find("Amazon S3");
        assert!(matches_filter(aws, "amazon", "S3"));
        assert!(matches_filter(aws, "aws", "All"));
        assert!(!matches_filter(aws, "aws", "OAuth"));
        let tb = find("Terabox");
        assert!(matches_filter(tb, "cookie", "Extra"));
        assert!(!matches_filter(tb, "cookie", "Virtual"));
        let crypt = find("Crypt");
        assert!(matches_filter(crypt, "encryption", "Virtual"));
        assert!(matches_filter(crypt, "", "Virtual"));
        let sftp = find("SFTP");
        assert!(matches_filter(sftp, "ssh", "Password"));
        assert!(!matches_filter(sftp, "ssh", "API key"));
        let dropbox = find("Dropbox");
        assert!(matches_filter(dropbox, "DROPBOX", "All"));
        assert!(matches_filter(dropbox, "", "All"));
        // Unknown category label matches nothing rather than everything.
        assert!(!matches_filter(gd, "", "NoSuchChip"));
        let count_all = all.iter().filter(|e| matches_filter(e, "", "All")).count();
        let count_extra = all.iter().filter(|e| matches_filter(e, "", "Extra")).count();
        assert_eq!(count_all, all.len());
        assert_eq!(count_extra, 4, "Alist/Alldebrid/Teldrive/Terabox");
    }
}
