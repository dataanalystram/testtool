use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudProvider {
    Local,
    Gcp,
    Aws,
    Azure,
}

/// Deployment profiles (see docs/adr/MULTICLOUD_TESTING.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    LocalCore,
    LocalGcp,
    LocalAws,
    LocalAzure,
    StagingGcp,
    StagingAws,
    StagingAzure,
    ProductionGcp,
    ByocGcp,
    ByocAws,
    ByocAzure,
}

impl Profile {
    pub const ALL: [Profile; 11] = [
        Profile::LocalCore,
        Profile::LocalGcp,
        Profile::LocalAws,
        Profile::LocalAzure,
        Profile::StagingGcp,
        Profile::StagingAws,
        Profile::StagingAzure,
        Profile::ProductionGcp,
        Profile::ByocGcp,
        Profile::ByocAws,
        Profile::ByocAzure,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::LocalCore => "local-core",
            Profile::LocalGcp => "local-gcp",
            Profile::LocalAws => "local-aws",
            Profile::LocalAzure => "local-azure",
            Profile::StagingGcp => "staging-gcp",
            Profile::StagingAws => "staging-aws",
            Profile::StagingAzure => "staging-azure",
            Profile::ProductionGcp => "production-gcp",
            Profile::ByocGcp => "byoc-gcp",
            Profile::ByocAws => "byoc-aws",
            Profile::ByocAzure => "byoc-azure",
        }
    }

    pub fn cloud_provider(self) -> CloudProvider {
        match self {
            Profile::LocalCore => CloudProvider::Local,
            Profile::LocalGcp | Profile::StagingGcp | Profile::ProductionGcp | Profile::ByocGcp => CloudProvider::Gcp,
            Profile::LocalAws | Profile::StagingAws | Profile::ByocAws => CloudProvider::Aws,
            Profile::LocalAzure | Profile::StagingAzure | Profile::ByocAzure => CloudProvider::Azure,
        }
    }

    pub fn is_local(self) -> bool {
        matches!(self, Profile::LocalCore | Profile::LocalGcp | Profile::LocalAws | Profile::LocalAzure)
    }

    /// Staging, production and BYOC must run against real cloud services.
    pub fn requires_real_cloud(self) -> bool {
        !self.is_local()
    }

    /// Profiles that hold real customer data.
    pub fn is_production(self) -> bool {
        matches!(self, Profile::ProductionGcp | Profile::ByocGcp | Profile::ByocAws | Profile::ByocAzure)
    }

    pub fn is_byoc(self) -> bool {
        matches!(self, Profile::ByocGcp | Profile::ByocAws | Profile::ByocAzure)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Profile::ALL.into_iter().find(|p| p.as_str() == s).ok_or_else(|| format!("unknown profile '{s}'"))
    }
}
