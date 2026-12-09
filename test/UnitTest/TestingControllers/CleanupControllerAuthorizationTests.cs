#nullable disable

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Altinn.Common.AccessToken.Constants;
using Altinn.Common.AccessToken.Services;
using Altinn.Common.PEP.Interfaces;
using Altinn.Platform.Storage.Clients;
using Altinn.Platform.Storage.Controllers;
using Altinn.Platform.Storage.Repository;
using Altinn.Platform.Storage.UnitTest.Fixture;
using Altinn.Platform.Storage.UnitTest.Mocks;
using Altinn.Platform.Storage.UnitTest.Mocks.Authentication;
using Altinn.Platform.Storage.UnitTest.Mocks.Clients;
using Altinn.Platform.Storage.UnitTest.Mocks.Repository;
using Altinn.Platform.Storage.UnitTest.Utils;
using Altinn.Platform.Storage.Wrappers;
using AltinnCore.Authentication.JwtCookie;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Wolverine;
using Xunit;

namespace Altinn.Platform.Storage.UnitTest.TestingControllers;

public class CleanupControllerAuthorizationTests(
    CleanupControllerAuthorizationTests.CleanupHostFixture fixture
) : IClassFixture<CleanupControllerAuthorizationTests.CleanupHostFixture>
{
    private const string _basePath = "storage/api/v1/cleanup/";

    private readonly HttpClient _client = fixture.Client;

    [Theory]
    [InlineData("cleanupinstances")]
    [InlineData("cleanupinstancemutationidempotency")]
    [InlineData("cleanupinstancesforapp/ttd/frontend-test")]
    [InlineData("cleanupdataelements")]
    public async Task Cleanup_NoAccessToken_Rejected(string route)
    {
        using HttpRequestMessage request = new(HttpMethod.Delete, _basePath + route);

        HttpResponseMessage response = await _client.SendAsync(request);

        AssertRejected(response);
    }

    [Theory]
    [InlineData("cleanupinstances")]
    [InlineData("cleanupinstancemutationidempotency")]
    [InlineData("cleanupinstancesforapp/ttd/frontend-test")]
    [InlineData("cleanupdataelements")]
    public async Task Cleanup_AccessTokenFromNonPlatformIssuer_Rejected(string route)
    {
        using HttpRequestMessage request = new(HttpMethod.Delete, _basePath + route);
        request.Headers.Add("PlatformAccessToken", CreatePlatformSignedToken("ttd"));

        HttpResponseMessage response = await _client.SendAsync(request);

        AssertRejected(response);
    }

    [Fact]
    public async Task Cleanup_UserBearerTokenWithoutAccessToken_Rejected()
    {
        using HttpRequestMessage request = new(
            HttpMethod.Delete,
            _basePath + "cleanupinstancesforapp/ttd/frontend-test"
        );
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            PrincipalUtil.GetToken(1337, 50001337)
        );

        HttpResponseMessage response = await _client.SendAsync(request);

        AssertRejected(response);
    }

    [Fact]
    public async Task Cleanup_PlatformAccessToken_ReachesAction()
    {
        using HttpRequestMessage request = new(
            HttpMethod.Delete,
            _basePath + "cleanupinstancemutationidempotency"
        );
        request.Headers.Add("PlatformAccessToken", PrincipalUtil.GetAccessToken());

        HttpResponseMessage response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static void AssertRejected(HttpResponseMessage response)
    {
        Assert.Contains(
            response.StatusCode,
            new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden }
        );
    }

    private static string CreatePlatformSignedToken(string issuer)
    {
        X509Certificate2 cert = X509CertificateLoader.LoadPkcs12FromFile(
            "platform-org.pfx",
            string.Empty
        );
        SecurityTokenDescriptor descriptor = new()
        {
            Subject = new ClaimsIdentity([
                new Claim(AccessTokenClaimTypes.App, "some-app", ClaimValueTypes.String, issuer),
            ]),
            Expires = DateTime.UtcNow.AddMinutes(1),
            SigningCredentials = new X509SigningCredentials(cert, SecurityAlgorithms.RsaSha256),
            Audience = "altinn.no",
            Issuer = issuer,
        };
        JwtSecurityTokenHandler handler = new();
        return handler.WriteToken(handler.CreateToken(descriptor));
    }

    public sealed class CleanupHostFixture : IDisposable
    {
        private readonly WebApplicationFactory<CleanupController> _factory;

        public CleanupHostFixture()
        {
            Mock<IInstanceMutationRepository> instanceMutationRepository = new();
            instanceMutationRepository
                .Setup(r =>
                    r.DeleteIdempotencyRecordsCreatedBefore(
                        It.IsAny<DateTime>(),
                        It.IsAny<int>(),
                        It.IsAny<CancellationToken>()
                    )
                )
                .ReturnsAsync(0);

            _factory = new TestApplicationFactory<CleanupController>().WithWebHostBuilder(
                builder =>
                {
                    builder.ConfigureTestServices(services =>
                    {
                        services.AddMockRepositories();
                        services.AddSingleton(instanceMutationRepository.Object);
                        services.AddSingleton(new Mock<IKeyVaultClientWrapper>().Object);
                        services.AddSingleton(new Mock<IMessageBus>().Object);
                        services.AddSingleton<
                            IPartiesWithInstancesClient,
                            PartiesWithInstancesClientMock
                        >();
                        services.AddSingleton<IPDP, PepWithPDPAuthorizationMockSI>();
                        services.AddSingleton<
                            IPostConfigureOptions<JwtCookieOptions>,
                            JwtCookiePostConfigureOptionsStub
                        >();
                        services.AddSingleton<IPublicSigningKeyProvider, PlatformKeyForAnyIssuer>();
                    });
                }
            );
            Client = _factory.CreateClient();
        }

        public HttpClient Client { get; }

        public void Dispose()
        {
            Client.Dispose();
            _factory.Dispose();
        }
    }

    private sealed class PlatformKeyForAnyIssuer : IPublicSigningKeyProvider
    {
        private readonly PublicSigningKeyProviderMock _inner = new();

        public Task<IEnumerable<SecurityKey>> GetSigningKeys(string issuer) =>
            _inner.GetSigningKeys("platform");
    }
}
