# Security

Report credential exposure, unsafe execution paths, traversal/write hazards in packaged utilities, incorrect attestation guidance, and privilege-boundary errors through a private GitHub security advisory:

https://github.com/KubeTEE-AI/kubetee-skills/security/advisories/new

Do not include client keys, private prompts, evidence tied to a private deployment, or production credentials in an advisory or public issue. Use synthetic reproduction data.

A catalog listing or successful SkillSpector scan does not prove universal runtime safety. Review the exact package version and its source before granting an agent network access, credentials, or execution permission. Installed copies are not automatically revoked when a package is withdrawn from the KubeTEE Skills Hub.
