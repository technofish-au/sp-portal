import {
  Alert,
  Badge,
  Button,
  Card,
  FileInput,
  Group,
  Loader,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createFileRoute } from '@tanstack/react-router';
import { useState } from 'react';
import { api, apiUpload } from '../api';
import { RequireAuth } from '../auth';
import { useCurrentOrg } from '../me';
import { formatBytes, formatTime } from '../ui';

interface StaffDownload {
  actor: string;
  at: string;
}

interface SupportBundle {
  id: string;
  name: string;
  case_ref?: string;
  size_bytes: number;
  uploaded_at: string;
  expires_at: string | null;
  staff_downloads?: StaffDownload[];
}

function SupportPage() {
  const org = useCurrentOrg();
  const queryClient = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const [caseRef, setCaseRef] = useState('');

  const bundles = useQuery({
    queryKey: ['support-bundles', org?.org.id],
    queryFn: () =>
      api<{ bundles: SupportBundle[] }>(`/v1/support-bundles?org_id=${org!.org.id}`),
    enabled: !!org,
  });

  const upload = useMutation({
    mutationFn: (f: File) => {
      const params = new URLSearchParams({ org_id: org!.org.id, name: f.name });
      if (caseRef.trim()) params.set('case_ref', caseRef.trim());
      return apiUpload<{ id: string }>(`/v1/support-bundles/upload?${params}`, f);
    },
    onSuccess: () => {
      setFile(null);
      setCaseRef('');
      void queryClient.invalidateQueries({ queryKey: ['support-bundles'] });
    },
  });

  return (
    <Stack gap="md">
      <Title order={1}>Support</Title>
      <Text c="dimmed">
        Upload a diagnostics bundle from your appliance for the support team.
        Generate one on the appliance console (Platform → System → Support), then
        drop it here — no direct connection from the appliance is needed.
      </Text>

      <Card withBorder>
        <Stack gap="sm">
          <Title order={3}>Upload a bundle</Title>
          {upload.isError && <Alert color="red">Upload failed: {upload.error.message}</Alert>}
          {upload.isSuccess && (
            <Alert color="green">Bundle received — support can see it now.</Alert>
          )}
          <Group align="flex-end" wrap="nowrap">
            <FileInput
              label="Bundle file"
              placeholder="sp-support-….age"
              value={file}
              onChange={setFile}
              accept=".age,.tar,.zst,.gz,.bin"
              style={{ flex: 1 }}
            />
            <TextInput
              label="Case reference"
              placeholder="optional"
              value={caseRef}
              onChange={(e) => setCaseRef(e.currentTarget.value)}
              w={180}
            />
            <Button
              disabled={!file || !org}
              loading={upload.isPending}
              onClick={() => file && upload.mutate(file)}
            >
              Upload
            </Button>
          </Group>
          <Text size="xs" c="dimmed">
            Bundles are kept for 30 days, then deleted automatically.
          </Text>
        </Stack>
      </Card>

      <Card withBorder padding="0">
        {bundles.isLoading && <Loader m="md" />}
        {bundles.isError && <Alert color="red">Failed to load uploaded bundles.</Alert>}
        {bundles.data && bundles.data.bundles.length === 0 && (
          <Text c="dimmed" p="md">
            No bundles uploaded yet.
          </Text>
        )}
        {bundles.data && bundles.data.bundles.length > 0 && (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Case</Table.Th>
                <Table.Th>Size</Table.Th>
                <Table.Th>Uploaded</Table.Th>
                <Table.Th>Expires</Table.Th>
                <Table.Th>Opened by support</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {bundles.data.bundles.map((b) => {
                const seen = b.staff_downloads ?? [];
                return (
                  <Table.Tr key={b.id}>
                    <Table.Td>
                      <Text ff="monospace" size="sm">
                        {b.name || b.id}
                      </Text>
                    </Table.Td>
                    <Table.Td>{b.case_ref ?? '—'}</Table.Td>
                    <Table.Td>{formatBytes(b.size_bytes)}</Table.Td>
                    <Table.Td>{formatTime(b.uploaded_at)}</Table.Td>
                    <Table.Td>{formatTime(b.expires_at)}</Table.Td>
                    <Table.Td>
                      {seen.length === 0 ? (
                        <Text size="sm" c="dimmed">
                          not yet
                        </Text>
                      ) : (
                        <Group gap="xs">
                          {seen.map((d, i) => (
                            <Tooltip
                              key={i}
                              label={`${d.actor} · ${formatTime(d.at)}`}
                            >
                              <Badge variant="light" color="blue">
                                {d.actor}
                              </Badge>
                            </Tooltip>
                          ))}
                        </Group>
                      )}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        )}
      </Card>
    </Stack>
  );
}

export const Route = createFileRoute('/support')({
  component: () => (
    <RequireAuth>
      <SupportPage />
    </RequireAuth>
  ),
});
