# Azure Artifact Signing

```toml
[profiles.azure]
provider            = "azure"
endpoint            = "https://eus.codesigning.azure.net"  # your account's region
account             = "contoso"
certificate_profile = "public-trust"
tenant_id           = "${env.AZURE_TENANT_ID}"
client_id           = "${env.AZURE_CLIENT_ID}"
client_secret       = "${input.secret}"

[profiles.azure.inputs.secret]
env = "AZURE_CLIENT_SECRET"
secret = true
```

endorse signs as a service principal: an app registration in Entra ID with a client secret, given the Artifact Signing Certificate Profile Signer role on the account or the certificate profile. It gets a token from Entra ID, fetches the profile's certificate chain, and sends only the hash to be signed. The secret goes only to Entra ID and the token only to the endpoint.

On your own machine you can skip the app registration and sign as yourself, through the Azure CLI:

```toml
[profiles.azure]
provider            = "azure"
auth                = "azure-cli"
endpoint            = "https://eus.codesigning.azure.net"
account             = "contoso"
certificate_profile = "public-trust"
tenant_id           = "contoso.onmicrosoft.com"   # optional: else az's current tenant
```

endorse runs `az account get-access-token` for the signing service (directly, with no shell), so run `az login` first. Your own account needs the Certificate Profile Signer role; owning the Artifact Signing account doesn't include it.

In GitHub Actions, the workflow can prove who it is instead of keeping a secret. Give the app registration a federated credential for GitHub Actions (Certificates & secrets → Federated credentials): issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`, and a subject naming what may sign, such as `repo:owner/name:ref:refs/heads/main` or `repo:owner/name:environment:release`. Then use `auth = "github-oidc"` with `tenant_id` and `client_id` and no secret, and let the job ask for an ID token:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - run: endorse sign -p azure dist/MyApp.exe
```

endorse asks GitHub for the job's ID token (from `ACTIONS_ID_TOKEN_REQUEST_URL`, with Entra's audience) and gives it to Entra ID in place of a secret. The subject must match exactly: pull request jobs have a different one, and jobs from forks get no token at all.

Things to know:

- The endpoint must be in the account's region, or signing fails. In a project's file it must be Microsoft's service, `https://REGION.codesigning.azure.net`, once any placeholders are filled; another address goes in [your own file](profiles.md#your-own-file).
- Microsoft renews the certificate every few days, so the chain is fetched on every run. If it's renewed during a run, the signature is refused and you sign again.
- Because the certificates are so short-lived, signatures from this provider must be timestamped; `timestamp = false` is an error.
- Timestamps come from Microsoft's server, `http://timestamp.acs.microsoft.com`, which Microsoft's documentation for Artifact Signing recommends, unless the profile names others in `timestamp.urls`.
- When the service says to slow down (HTTP 429), endorse waits as long as it asks, up to 30 seconds, and tries up to three times ([`max_wait` and `retries`](limits.md) change that). A request that starts a signature is never repeated after any other failure, so a signature isn't spent twice.
- Up to four signatures are in progress at once with one certificate profile. That's a cautious choice, not a published limit; `concurrent` changes it.
- Tried against the real service with the Azure CLI login: 64-bit and 32-bit PE files and an MSI, several in one run and through the agent, all accepted by Windows. The client-secret and GitHub Actions logins are tested only against the fake service so far.
