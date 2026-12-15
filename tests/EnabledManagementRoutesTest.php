<?php

namespace IdaasPassportTests;

use Idaas\Passport\Model\Client;
use Illuminate\Support\Facades\Gate;
use PHPUnit\Framework\Attributes\DataProvider;

class EnabledManagementRoutesTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('passport.oidc_management_routes', true);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__ . '/../vendor/laravel/passport/database/migrations');
    }

    public static function managementRoutes(): array
    {
        return ManagementRoutesTest::managementRoutes();
    }

    #[DataProvider('managementRoutes')]
    public function testGuestsAreUnauthenticated(string $method, string $uri)
    {
        $this->json($method, $uri)->assertUnauthorized();
    }

    #[DataProvider('managementRoutes')]
    public function testUsersAreForbiddenWithoutTheGate(string $method, string $uri)
    {
        $this->actingAs(new TestUser(), 'api');

        $this->json($method, $uri)->assertForbidden();
    }

    #[DataProvider('managementRoutes')]
    public function testUsersAreForbiddenWhenTheGateDenies(string $method, string $uri)
    {
        Gate::define('manage-oidc-clients', fn () => false);
        $this->actingAs(new TestUser(), 'api');

        $this->json($method, $uri)->assertForbidden();
    }

    public function testAGuestCannotChangeAClientsRedirectUris()
    {
        $client = $this->client();

        $this->putJson('/oauth/connect/register/' . $client->client_id, [
            'client_name' => $client->client_name,
            'redirect_uris' => ['https://attacker.example/callback'],
        ])->assertUnauthorized();

        $this->assertSame(['https://example.com/callback'], $client->fresh()->redirect_uris);
    }

    public function testAnAuthorizedUserCanListClientsWithoutTheirSecrets()
    {
        $client = $this->client();
        Gate::define('manage-oidc-clients', fn () => true);
        $this->actingAs(new TestUser(), 'api');

        $this->getJson('/oauth/connect/register')
            ->assertOk()
            ->assertJsonPath('0.client_id', $client->client_id)
            ->assertJsonMissingPath('0.secret');
    }

    public function testTheMiddlewareCanBeConfigured()
    {
        $this->assertSame(
            ['api', 'auth:api', 'can:manage-oidc-clients'],
            \Idaas\Passport\Passport::managementMiddleware()
        );

        config(['passport.oidc_management_middleware' => ['api', 'auth:api']]);

        $this->assertSame(['api', 'auth:api'], \Idaas\Passport\Passport::managementMiddleware());
    }

    private function client(): Client
    {
        $client = new Client();
        $client->forceFill([
            'client_name' => 'Managed Client',
            'secret' => 'not-a-real-secret',
            'redirect_uris' => ['https://example.com/callback'],
            'personal_access_client' => false,
            'password_client' => false,
            'revoked' => false,
        ])->save();

        return $client->fresh();
    }
}
