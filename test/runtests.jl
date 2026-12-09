using AzSessions, Base64, Dates, HTTP, JSON, JWTs, Logging, Test

AzSessions.write_manifest(;client_id=ENV["CLIENT_ID"], client_secret=ENV["CLIENT_SECRET"], tenant=ENV["TENANT"])

function running_on_azure()
    try
        HTTP.request(
            "GET",
            "http://169.254.169.254/metadata/instance?api-version=2017-08-01";
            headers = ["Metadata"=>"true"])
        return true
    catch
        return false
    end
end

if running_on_azure()
    # TODO - not sure why this doesn't work on CI
    @test_skip @testset "AzSessions, VM" begin
        session = AzSession(;protocol=AzVMCredentials)
        @test now(Dates.UTC) <= session.expiry
        t = token(session)
        @test isa(t,String)
        t2 = token(session)
        @test t2 == t

        session.token = "x"
        session.expiry = now(Dates.UTC) - Dates.Second(1)
        t2 = token(session)
        @test t2 != "x"
    end
end

@testset "AzSessions, Client Credentials" begin
    session = AzSession(;protocol=AzClientCredentials, client_id=ENV["CLIENT_ID"], client_secret=ENV["CLIENT_SECRET"])
    @test now(Dates.UTC) < session.expiry
    t = token(session)
    @test isa(t,String)
    t2 = token(session)
    @test t2 == t

    session.token = "x"
    session.expiry = now(Dates.UTC) - Dates.Second(1)
    t2 = token(session)
    @test t2 != "x"
end

@testset "AzSessions, Client Credentials with mis-spelling" begin
    session = AzSession(;protocal=AzClientCredentials, client_id=ENV["CLIENT_ID"], client_secret=ENV["CLIENT_SECRET"])
    @test now(Dates.UTC) < session.expiry
    t = token(session)
    @test isa(t,String)
    t2 = token(session)
    @test t2 == t

    session.token = "x"
    session.expiry = now(Dates.UTC) - Dates.Second(1)
    t2 = token(session)
    @test t2 != "x"
end

# TODO: requires user interaction (can we use Mocking.jl)
@test_skip @testset "AzSessions, Device code flow credentials" begin
    session = AzSession(;protocol=AzDeviceCodeFlowCredentials)
    @test now(Dates.UTC) <= session.expiry
    t = token(session)
    @test isa(t,String)
    t2 = token(session)
    @test t2 == t

    session.token == "x"
    session.expiry = now(Dates.UTC) - Dates.Second(1)
    t2 = token(session)
    @test t2 != "x"

    session2 = AzSession(session;scope="https://storage.azure.com/user_impersonation")
    t = token(session2)
    decodedJWT = JWTs.claims(JWTs.JWT(;jwt=t))
    @test decodedJWT["aud"] == "https://storage.azure.com"
end

# TODO - the following testset will only work if the machine can start a web-browser
@test_skip @testset "AzSessions, Authorization code flow credentials" begin
    session = AzSession(;protocol=AzAuthCodeFlowCredentials)
    @test now(Dates.UTC) <= session.expiry
    t = token(session)
    @test isa(t,String)
    t2 = token(session)
    @test t2 == t

    session.token == "x"
    session.expiry = now(Dates.UTC) - Dates.Second(1)
    t2 = token(session)
    @test t2 != "x"

    session2 = AzSession(session;scope="https://storage.azure.com/user_impersonation")
    t = token(session2)
    decodedJWT = JWTs.claims(JWTs.JWT(;jwt=t))
    @test decodedJWT["aud"] == "https://storage.azure.com"
end

# TODO: requires user interaction, can we use Mocking.jl?
@test_skip @testset "AzSessions, Device code flow credentials is the default" begin
    session = AzSession()
    @test now(Dates.UTC) <= session.expiry
    t = token(session)
    @test isa(t,String)
    t2 = token(session)
    @test t2 == t

    session.token == "x"
    session.expiry = now(Dates.UTC) - Dates.Second(1)
    t2 = token(session)
    @test t2 != "x"
end

@testset "AzSessions, Client Credentials, serialize" begin
    session = AzSessions.AzClientCredentialsSession(
        "AzClientCredentials",
        "myclientid",
        "myclientsecret",
        now(),
        "myresource",
        "mytenant",
        "mytoken")

    jsonsession = JSON.json(session)
    _session = AzSession(jsonsession)

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.client_secret == _session.client_secret
    @test session.expiry == _session.expiry
    @test session.resource == _session.resource
    @test session.tenant == _session.tenant
    @test session.token == _session.token

    _session = AzSession(JSON.parse(jsonsession))
    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.client_secret == _session.client_secret
    @test session.expiry == _session.expiry
    @test session.resource == _session.resource
    @test session.tenant == _session.tenant
    @test session.token == _session.token
end

@testset "AzSessions, VM Credentials, serialize" begin
    session = AzSessions.AzVMSession(
        "AzVMCredentials",
        now(),
        "myresource",
        "mytoken")

    jsonsession = JSON.json(session)
    _session = AzSession(jsonsession)

    @test session.protocol == _session.protocol
    @test session.expiry == _session.expiry
    @test session.resource == _session.resource
    @test session.token == _session.token
end

@testset "AzSessions, Auth Code Credentials, serialize" begin
    session = AzSessions.AzAuthCodeFlowSession(
        "AzAuthCodeFlowCredentials",
        "clientid",
        now(),
        "myidtoken",
        false,
        "redirecturi",
        "refreshtoken",
        "scopeauth",
        "scopetoken",
        "tenant",
        "token")

    jsonsession = JSON.json(session)
    _session = AzSession(jsonsession)

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.expiry == _session.expiry
    @test session.id_token == _session.id_token
    @test session.redirect_uri == _session.redirect_uri
    @test session.refresh_token == _session.refresh_token
    @test session.scope_auth == _session.scope_auth
    @test session.scope == _session.scope
    @test session.tenant == _session.tenant
    @test session.token == _session.token

    _session = AzSession(JSON.parse(jsonsession))

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.expiry == _session.expiry
    @test session.id_token == _session.id_token
    @test session.redirect_uri == _session.redirect_uri
    @test session.refresh_token == _session.refresh_token
    @test session.scope_auth == _session.scope_auth
    @test session.scope == _session.scope
    @test session.tenant == _session.tenant
    @test session.token == _session.token
end

@testset "AzSessions, Device Code Credentials, serialize" begin
    session = AzSessions.AzDeviceCodeFlowSession(
        "AzDeviceCodeFlowCredentials",
        "myclientid",
        now(),
        "myidtoken",
        true,
        "myrefreshtoken",
        "myscope",
        "myscope_auth",
        "mytenant",
        "mytoken")

    jsonsession = JSON.json(session)
    _session = AzSession(jsonsession)

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.expiry == _session.expiry
    @test session.id_token == _session.id_token
    @test session.refresh_token == _session.refresh_token
    @test session.scope == _session.scope
    @test session.scope_auth == _session.scope_auth
    @test session.tenant == _session.tenant
    @test session.token == _session.token

    _session = AzSession(JSON.parse(jsonsession))

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.expiry == _session.expiry
    @test session.id_token == _session.id_token
    @test session.refresh_token == _session.refresh_token
    @test session.scope == _session.scope
    @test session.scope_auth == _session.scope_auth
    @test session.tenant == _session.tenant
    @test session.token == _session.token
end

@testset "AzSesions, Client Credentials, copy" begin
    session = AzSessions.AzClientCredentialsSession(
        "AzClientCredentials",
        "myclientid",
        "myclientsecret",
        now(),
        "myresource",
        "mytenant",
        "mytoken")

    _session = copy(session)
    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.client_secret == _session.client_secret
    @test session.expiry == _session.expiry
    @test session.resource == _session.resource
    @test session.tenant == _session.tenant
    @test session.token == _session.token
end

@testset "AzSessions, VM Credentials, copy" begin
    session = AzSessions.AzVMSession(
        "AzVMCredentials",
        now(),
        "myresource",
        "mytoken")

    _session = copy(session)

    @test session.protocol == _session.protocol
    @test session.expiry == _session.expiry
    @test session.resource == _session.resource
    @test session.token == _session.token
end

@testset "AzSessions, Auth code flow credentials, copy" begin
    session = AzSessions.AzAuthCodeFlowSession(
        "AzAuthCodeFlowCredentials",
        "clientid",
        now(),
        "myidtoken",
        false,
        "redirecturi",
        "refreshtoken",
        "scopeauth",
        "scopetoken",
        "tenant",
        "token")

    _session = copy(session)

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.expiry == _session.expiry
    @test session.id_token == _session.id_token
    @test session.redirect_uri == _session.redirect_uri
    @test session.refresh_token == _session.refresh_token
    @test session.scope_auth == _session.scope_auth
    @test session.scope == _session.scope
    @test session.tenant == _session.tenant
    @test session.token == _session.token
end

@testset "AzSessions, Device Code Credentials, copy" begin
    session = AzSessions.AzDeviceCodeFlowSession(
        "AzDeviceCodeFlowCredentials",
        "myclientid",
        now(),
        "myidtoken",
        true,
        "myrefreshtoken",
        "myscope",
        "myscope_auth",
        "mytenant",
        "mytoken")

    _session = copy(session)

    @test session.protocol == _session.protocol
    @test session.client_id == _session.client_id
    @test session.expiry == _session.expiry
    @test session.id_token == _session.id_token
    @test session.refresh_token == _session.refresh_token
    @test session.scope == _session.scope
    @test session.scope_auth == _session.scope_auth
    @test session.tenant == _session.tenant
    @test session.token == _session.token
end

@testset "AzSessions, token cache stays readable by older versions" begin
    session = AzSessions.AzDeviceCodeFlowSession(
        "AzDeviceCodeFlowCredentials",
        "myclientid",
        now(),
        "myidtoken",
        false,
        "myrefreshtoken",
        "myscope",
        "myscope_auth",
        "mytenant",
        "mytoken")

    d = Dict{String,Any}(JSON.parse(JSON.json(session)))
    @test d["lock"] == false # older AzSessions versions read this entry
    delete!(d, "lock")
    @test AzSession(d).token == "mytoken"
end

@testset "AzSessions, Device code flow, concurrent token calls" begin
    # an unsigned token for the session's audience, so that token() returns it without contacting Azure
    b64url(s) = rstrip(replace(base64encode(s), "+"=>"-", "/"=>"_"), '=')
    jwt = join([b64url("""{"alg":"none","typ":"JWT"}"""), b64url("""{"aud":"https://storage.azure.com"}"""), "x"], ".")
    scope = "openid+offline_access+https://storage.azure.com/user_impersonation"
    session = AzSessions.AzDeviceCodeFlowSession("AzDeviceCodeFlowCredentials", "myclientid", now(Dates.UTC) + Hour(1), "", false, "", scope, scope, "mytenant", jwt)
    @test token(session) == jwt # also compiles token(), so that the timing below is not affected

    tokens = Vector{String}(undef, 16)
    elapsed = @elapsed @sync for i in eachindex(tokens)
        Threads.@spawn tokens[i] = token(session)
    end
    @test all(==(jwt), tokens)
    @test elapsed < 0.5 # calls that overlapped used to wait a whole second
end

@testset "AzSessions, merge scopes" begin
    session = AzSession(;
        scope="openid+offline_access+https://management.azure.com/user_impersonation",
        scope_auth = "openid+offline_access+https://storage.azure.com/user_impersonation",
        lazy = true)

    scopes = split(session.scope_auth, '+')
    @test length(scopes) == 4
    @test length(unique(scopes)) == 4
    for scope in scopes
        @test scope  ∈ ["openid","offline_access","https://management.azure.com/user_impersonation","https://storage.azure.com/user_impersonation"]
    end
end

@testset "AzSessions, VM credentials, scrub" begin
    session = AzSessions.AzClientCredentialsSession(
            "AzClientCredentials",
            "myclientid",
            "myclientsecret",
            now(),
            "myresource",
            "mytenant",
            "mytoken")

    scrub!(session)

    @test session.client_secret == ""
    @test session.token == ""
end

@testset "AzSessions, Auth code flow, scrub" begin
    session = AzSessions.AzAuthCodeFlowSession(
        "AzAuthCodeFlowCredentials",
        "clientid",
        now(),
        "myidtoken",
        false,
        "redirecturi",
        "refreshtoken",
        "scopeauth",
        "scopetoken",
        "tenant",
        "token")

    scrub!(session)

    @test session.id_token == ""
    @test session.refresh_token == ""
    @test session.token == ""
end

@testset "AzSessions, Device code flow, scrub" begin
    session = AzSessions.AzDeviceCodeFlowSession(
        "AzDeviceCodeFlowCredentials",
        "myclientid",
        now(),
        "myidtoken",
        true,
        "myrefreshtoken",
        "myscope",
        "myscope_auth",
        "mytenant",
        "mytoken")

    scrub!(session)

    @test session.id_token == ""
    @test session.refresh_token == ""
    @test session.token == ""
end

@testset "AzSessions, write_manifest" begin
    AzSessions.write_manifest(;client_id="myclientid", client_secret="myclientsecret", tenant="mytenant")

    manifest = JSON.parse(read(AzSessions.manifestfile(), String))
    @test manifest["client_id"] == "myclientid"
    @test manifest["client_secret"] == "myclientsecret"
    @test manifest["tenant"] == "mytenant"
end

AzSessions.write_manifest(;client_id=ENV["CLIENT_ID"], client_secret=ENV["CLIENT_SECRET"], tenant=ENV["TENANT"], protocol="AzClientCredentials")
@testset "AzSessions, Client Credentials is the default" begin
    session = AzSession()
    @test session.protocol == "AzClientCredentials"
    @test now(Dates.UTC) < session.expiry
    t = token(session)
    @test isa(t,String)
    t2 = token(session)
    @test t2 == t

    session.token = "x"
    session.expiry = now(Dates.UTC) - Dates.Second(1)
    t2 = token(session)
    @test t2 != "x"
end
AzSessions.write_manifest(;client_id=ENV["CLIENT_ID"], client_secret=ENV["CLIENT_SECRET"], tenant=ENV["TENANT"], protocol="")

@testset "AzSessions, retrywarn" begin
    e = HTTP.StatusError(401, HTTP.Response(401; body="body", request=HTTP.Request("GET", "http://something.domain.com")))

    io = IOBuffer()
    logger = ConsoleLogger(io, Logging.Info)
    with_logger(logger) do
        AzSessions.retrywarn(2, 60, e)
    end
    s = String(take!(io))
    @test contains(s, "401")
end

@testset "AzSessions, retry DNS errors" begin
    e = HTTP.DNSError("login.microsoftonline.com", ErrorException("Temporary failure in name resolution"))
    @test AzSessions.isretryable(e, 1.0) == (true, 1.0)

    ncalls = Ref(0)
    r = with_logger(NullLogger()) do
        AzSessions.@retry 2 (ncalls[] += 1) == 1 ? throw(e) : "ok"
    end
    @test r == "ok"
    @test ncalls[] == 2
end
