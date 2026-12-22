<?php

namespace IdaasPassportTests;

use Laravel\Passport\Bridge\AccessToken;
use Laravel\Passport\Bridge\Scope;

class AccessTokenEntity extends AccessToken
{
    public function getClaims()
    {
        return ['test'];
    }

    public function getScopes(): array
    {
        return [
            new Scope('openid')
        ];
    }
}
