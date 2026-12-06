-- Exercise the native binding against the XML schemas shipped in the image.
local saml = require "saml"
local sp = require "resty.saml"
assert(type(require("resty.http").new) == "function")
local schema = "/usr/local/openresty/luajit/share/lua/5.1/resty/saml"
local err = sp.init({ data_dir = schema })
assert(not err, err)

local function read(path)
    local f = assert(io.open(path, "rb"))
    local content = assert(f:read("*a"))
    assert(f:close())
    return content
end

local pem = read("/tmp/saml-ci.crt")
local key = assert(saml.key_read_memory(read("/tmp/saml-ci.key"), saml.KeyDataFormatPem))
saml.key_add_cert_memory(key, pem, saml.KeyDataFormatCertPem)
local cert = assert(saml.key_read_memory(pem, saml.KeyDataFormatCertPem))
local manager = assert(saml.create_keys_manager({ cert }))
saml.key_add_ca_memory(manager, pem)
local algorithm = assert(saml.find_transform_by_href("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"))
local response = [[
<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:s="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
<s:Issuer>urn:test:idp</s:Issuer>
<p:Status>
<p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
</p:Status>
<s:Assertion ID="_assertion" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
<s:Issuer>urn:test:idp</s:Issuer>
<s:Subject>
<s:NameID>ci-user</s:NameID>
</s:Subject>
<s:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z">
<s:AuthnContext>
<s:AuthnContextClassRef>urn:test:auth</s:AuthnContextClassRef>
</s:AuthnContext>
</s:AuthnStatement>
</s:Assertion>
</p:Response>
]]
local signed = assert(saml.sign_xml(key, algorithm, response,
    { id_attr = "ID", insert_after = { saml.XMLNS_ASSERTION, "Issuer" } }))
local doc, reason = saml.binding_post_parse(ngx.encode_base64(signed), function() return manager end)
assert(not reason, reason)
assert(saml.doc_name_id(doc) == "ci-user")
