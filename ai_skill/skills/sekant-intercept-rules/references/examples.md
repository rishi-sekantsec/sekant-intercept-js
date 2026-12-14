# Worked examples

Each block is exactly what the model should return, minus the one-line intent label.

## Upload, block AI sites, allowlist silent

```yara
rule upload_block_ai_sites
{
    meta:
        sk_rule_type = "upload_policy"
        action       = "block"
        message      = "Uploads to AI sites are blocked by policy."

    condition:
        taburl.tagMatches("sekant_category:ai")
        and not taburl.tagMatchesGlob("allowlists:*")
}
```

## Upload, warn on PDFs at file-sharing sites

```yara
rule upload_warn_filehosting_pdf
{
    meta:
        sk_rule_type = "upload_policy"
        sk_file_ext  = "pdf"
        action       = "warn"
        message      = "PDF uploads to file-sharing sites are logged by policy."

    condition:
        taburl.tagMatches("sekant_category:filehosting")
        and not taburl.tagMatchesGlob("allowlists:*")
}
```

## Upload, block everything outside four categories, warn inside

```yara
rule upload_block_outside_categories
{
    meta:
        sk_rule_type = "upload_policy"
        action       = "block"
        message      = "Uploads are blocked on this site by policy."

    condition:
        (not (
            taburl.tagMatches("sekant_category:ai")
            or taburl.tagMatches("sekant_category:filehosting")
            or taburl.tagMatches("sekant_category:email")
            or taburl.tagMatches("sekant_category:top_100k")
        ))
        and not taburl.tagMatchesGlob("allowlists:*")
}

rule upload_warn_known_categories
{
    meta:
        sk_rule_type = "upload_policy"
        action       = "warn"
        message      = "Uploads on this site are logged by policy."

    condition:
        (
            taburl.tagMatches("sekant_category:ai")
            or taburl.tagMatches("sekant_category:filehosting")
            or taburl.tagMatches("sekant_category:email")
            or taburl.tagMatches("sekant_category:top_100k")
        )
        and not taburl.tagMatchesGlob("allowlists:*")
}
```

## Upload, only secops on their own laptops

```yara
rule upload_only_secops_devices
{
    meta:
        sk_rule_type = "upload_policy"
        action       = "block"
        message      = "Uploads are restricted to approved security staff on approved computers."

    condition:
        not (
            sekant.profileMatchesGlob("*@secops.example")
            or sekant.computerMatchesGlob("SEC-LAPTOP-*")
        )
}
```

## Download, block executables

```yara
rule download_block_executable
{
    meta:
        action  = "block"
        message = "Download blocked: executable files are not allowed from this site."

    condition:
        (sekant.file_category == "executable" or sekant.hasFileType("exe"))
        and not taburl.tagMatchesGlob("allowlists:*")
}
```

## Download, block risky files from unfamiliar sites

```yara
rule download_block_risky_from_unfamiliar
{
    meta:
        action  = "block"
        message = "Download blocked: risky file from an unfamiliar site."

    condition:
        sekant.unfamiliar_site == true
        and (
            sekant.is_encrypted == true
            or sekant.ext_mismatch_content == true
            or sekant.suspicious_double_ext == true
            or sekant.file_category == "executable"
        )
}
```

## Download, warn on cross-origin PDFs

```yara
rule download_warn_cross_origin_pdf
{
    meta:
        action  = "warn"
        message = "PDF downloaded from a different origin than the page."

    condition:
        sekant._same_origin == false
        and (sekant.mime == "application/pdf" or sekant.hasFileType("pdf"))
}
```

## Clipboard, block private keys

```yara
rule clipboard_block_private_key
{
    strings:
        $rsa  = "BEGIN RSA PRIVATE KEY"
        $pem  = "BEGIN PRIVATE KEY"
        $sshk = "BEGIN OPENSSH PRIVATE KEY"

    meta:
        action  = "block"
        message = "Pasting a private key is blocked by policy."

    condition:
        any of them
}
```

## Clipboard, block Indian ID numbers

```yara
rule clipboard_block_indian_id_numbers
{
    strings:
        $aadhaar   = /\b[2-9][0-9]{3}[ -][0-9]{4}[ -][0-9]{4}\b/
        $aadhaar12 = /\b[2-9][0-9]{11}\b/
        $passport  = /\b[A-Z][0-9]{7}\b/
        $pan       = /\b[A-Z]{5}[0-9]{4}[A-Z]\b/

    meta:
        action  = "block"
        message = "Copying government ID numbers (Aadhaar, passport, PAN) is blocked by policy."

    condition:
        any of them
}
```

`$aadhaar12` is the noisy one: it matches any 12-digit run starting with 2 to 9. Drop it when users only copy the separated form, or gate it on a nearby keyword.

## Clipboard, warn on contact data copied from the CRM

```yara
rule clipboard_warn_crm_export
{
    strings:
        $email = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
        $phone = /\+?[0-9][0-9 ()-]{8,}[0-9]/

    meta:
        action  = "warn"
        message = "Copying customer contact data is logged by policy."

    condition:
        taburl.hostMatchesGlob("*.crm.example")
        and 2 of them
}
```

## Generic content scan, flag a JWT

```yara
rule generic_detect_jwt
{
    strings:
        $jwt = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/

    meta:
        action  = "warn"
        message = "A JSON web token was found in this content."

    condition:
        $jwt
}
```

## Host families, three forms

```yara
rule host_exact_block
{
    meta:
        action  = "block"
        message = "Uploads to this host are blocked by policy."

    condition:
        taburl.hostname == "chatgpt.com"
}

rule host_glob_block
{
    meta:
        action  = "block"
        message = "Uploads to this vendor are blocked by policy."

    condition:
        taburl.hostMatchesGlob("*.openai.com")
}

rule host_regex_block
{
    meta:
        action  = "block"
        message = "Uploads to a known AI service are blocked by policy."

    condition:
        taburl.hostname matches /(^|\.)(chatgpt\.com|openai\.com|claude\.ai)$/
}
```

Use exact for one host, glob for a host plus subdomains, regex for a family a glob cannot express. Remember the apex is not covered by `*.domain`, and `matches` needs anchors.

## Common mistakes to avoid

```yara
// wrong: inverts the exemption, blocks only non-secops users on secops laptops
and not (sekant.profileMatchesGlob("*@secops.example") or not sekant.computerMatchesGlob("SEC-*"))

// wrong: unanchored regex, also matches openai.com.evil.com
taburl.hostname matches /openai\.com/

// wrong: glob has no alternation, so this never matches
sk_file_ext = "docx|xlsx"

// wrong: reports the document ids, misses subdomains and the suffix attack
taburl.hostname == "openai.com" and taburl.hostname == "www.openai.com"

// wrong: permanent veto, the identity array is never equal to an empty string
not (sekant.profile_email == "")
```
