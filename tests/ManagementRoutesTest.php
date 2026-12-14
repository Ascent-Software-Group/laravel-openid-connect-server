<?php

namespace IdaasPassportTests;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Client management and provider-update routes are off by default; see
 * EnabledManagementRoutesTest for their behaviour once an app opts in.
 */
class ManagementRoutesTest extends TestCase
{
    public static function managementRoutes(): array
    {
        return [
            'list clients' => ['GET', '/oauth/connect/register'],
            'create client' => ['POST', '/oauth/connect/register'],
            'read client' => ['GET', '/oauth/connect/register/some-client'],
            'update client' => ['PUT', '/oauth/connect/register/some-client'],
            'revoke client' => ['DELETE', '/oauth/connect/register/some-client'],
            'update provider' => ['PUT', '/oauth/oidc/provider'],
        ];
    }

    #[DataProvider('managementRoutes')]
    public function testManagementRoutesAreNotRegisteredByDefault(string $method, string $uri)
    {
        try {
            $this->app['router']->getRoutes()->match(Request::create($uri, $method));
            $this->fail("$method $uri is registered");
        } catch (NotFoundHttpException|MethodNotAllowedHttpException) {
            $this->addToAssertionCount(1);
        }
    }

    #[DataProvider('managementRoutes')]
    public function testManagementRoutesCannotBeReachedByDefault(string $method, string $uri)
    {
        Gate::define('manage-oidc-clients', fn () => true);
        $this->actingAs(new TestUser(), 'api');

        $this->assertContains($this->json($method, $uri)->getStatusCode(), [404, 405]);
    }

    public function testTheProviderDocumentStaysPublic()
    {
        $route = $this->app['router']->getRoutes()->match(Request::create('/oauth/oidc/provider', 'GET'));

        $this->assertSame(['api'], $route->gatherMiddleware());
    }
}
