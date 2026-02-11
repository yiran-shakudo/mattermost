// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

import React from 'react';
import {defineMessage} from 'react-intl';

import {LicenseSkus} from 'utils/constants';

import GroupsSVG from './images/groups_svg';

import FeatureDiscovery from '../index';

const KeycloakFeatureDiscovery: React.FC = () => {
    return (
        <FeatureDiscovery
            featureName='keycloak'
            minimumSKURequiredForFeature={LicenseSkus.Professional}
            title={defineMessage({
                id: 'admin.keycloak_feature_discovery.title',
                defaultMessage: 'Integrate Keycloak SSO with OpenID Connect in Mattermost Professional',
            })}
            copy={defineMessage({
                id: 'admin.keycloak_feature_discovery.copy',
                defaultMessage: 'When you connect Keycloak as your single sign-on provider, your team can access Mattermost without having to re-enter their Keycloak credentials. Available only on Mattermost Professional and above.',
            })}
            learnMoreURL='https://docs.mattermost.com/administration-guide/onboard/sso-keycloak.html'
            featureDiscoveryImage={
                <GroupsSVG
                    width={276}
                    height={170}
                />
            }
        />
    );
};

export default KeycloakFeatureDiscovery;
