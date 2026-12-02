import { Anchor, Card, List, Stack, Text, Title } from '@mantine/core';
import { createFileRoute } from '@tanstack/react-router';

function SourceOfferPage() {
  return (
    <Stack gap="md" maw={760}>
      <Title order={1}>Open-source software &amp; source offer</Title>
      <Text>
        ServerPerch appliances run Debian GNU/Linux, which includes software
        distributed under the GNU General Public License (GPL), the GNU
        Lesser General Public License (LGPL), and other free-software
        licences. This page is our written offer of the corresponding source
        code for that software, as required by those licences.
      </Text>

      <Card withBorder>
        <Stack gap="xs">
          <Title order={3}>Corresponding source</Title>
          <Text>
            Every release publishes an SBOM manifest (
            <Text span ff="monospace">
              debian-packages.txt
            </Text>
            ) listing the exact name and version of every Debian package in
            the appliance image. Source code for each listed package is
            available from the Debian snapshot archive:
          </Text>
          <List>
            <List.Item>
              <Anchor
                href="https://snapshot.debian.org/"
                target="_blank"
                rel="noreferrer"
              >
                snapshot.debian.org
              </Anchor>{' '}
              — search by package name and the exact version from the
              manifest
            </List.Item>
            <List.Item>
              <Anchor
                href="https://sources.debian.org/"
                target="_blank"
                rel="noreferrer"
              >
                sources.debian.org
              </Anchor>{' '}
              — browse and download Debian source packages
            </List.Item>
          </List>
          <Text>
            The licence texts themselves are installed on every appliance
            under{' '}
            <Text span ff="monospace">
              /usr/share/doc/&lt;package&gt;/copyright
            </Text>{' '}
            and also ship inside each release&apos;s notices bundle (
            <Text span ff="monospace">
              debian-copyright.tar.zst
            </Text>
            ).
          </Text>
        </Stack>
      </Card>

      <Card withBorder>
        <Stack gap="xs">
          <Title order={3}>Written offer</Title>
          <Text>
            If you cannot obtain the corresponding source from the snapshot
            archive above, email{' '}
            <Anchor href="mailto:support@serverperch.com">
              support@serverperch.com
            </Anchor>{' '}
            with the subject &quot;Source request&quot; and the release
            version you run (shown in Platform → System → Updates). We will
            provide the source on a durable physical medium or by download,
            for a charge no more than our reasonable cost of distribution.
          </Text>
          <Text c="dimmed" size="sm">
            This offer is valid for three years from the date you received
            the appliance image, as required by GPL §6(b).
          </Text>
        </Stack>
      </Card>

      <Card withBorder>
        <Stack gap="xs">
          <Title order={3}>Third-party notices</Title>
          <Text>
            Each release bundles <Text span ff="monospace">THIRD-PARTY-NOTICES</Text>{' '}
            covering the Go modules, npm packages and Debian packages that
            ship in it — see your release&apos;s{' '}
            <Text span ff="monospace">
              dist/notices
            </Text>{' '}
            artifact for the full per-package licence texts.
          </Text>
        </Stack>
      </Card>
    </Stack>
  );
}

export const Route = createFileRoute('/source-offer')({
  component: SourceOfferPage,
});
