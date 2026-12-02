import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Loader,
  SegmentedControl,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createFileRoute } from '@tanstack/react-router';
import { useState } from 'react';
import { api, apiPost } from '../../api';
import { AdminNav } from '../../adminNav';
import { RequireStaff } from '../../auth';
import { formatTime } from '../../ui';

interface PendingAction {
  id: string;
  kind: string;
  target_id: string;
  org_id: string;
  detail: {
    affected_instances?: number;
    restricted_after?: number;
    fleet_active?: number;
    share_pct?: number;
  } | null;
  requested_by: string;
  status: 'pending' | 'approved' | 'rejected';
  created_at: string;
  resolved_by?: string;
  resolved_at?: string;
}

const KIND_LABELS: Record<string, string> = {
  'licence.revoke': 'Licence revoke',
};

function AdminApprovalsPage() {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState('pending');
  const [error, setError] = useState<string | null>(null);

  const actions = useQuery({
    queryKey: ['admin-pending-actions', status],
    queryFn: () =>
      api<{ actions: PendingAction[] }>(
        `/v1/admin/pending-actions?status=${status === 'all' ? '' : status}`,
      ),
  });
  const refresh = () =>
    void queryClient.invalidateQueries({ queryKey: ['admin-pending-actions'] });

  const resolve = useMutation({
    mutationFn: ({ id, op }: { id: string; op: 'approve' | 'reject' }) =>
      apiPost(`/v1/admin/pending-actions/${id}/${op}`, {}),
    onSuccess: () => {
      setError(null);
      refresh();
    },
    onError: (e: Error) => setError(e.message),
  });

  return (
    <RequireStaff>
      <Stack>
        <Group justify="space-between">
          <Title order={2}>Approval queue</Title>
          <AdminNav />
        </Group>
        <Text c="dimmed" size="sm">
          Actions that exceed the mass-revocation safety cap are staged here —
          a second staff member must approve before they execute. You cannot
          approve an action you requested.
        </Text>
        <SegmentedControl
          value={status}
          onChange={setStatus}
          data={[
            { value: 'pending', label: 'Pending' },
            { value: 'approved', label: 'Approved' },
            { value: 'rejected', label: 'Rejected' },
            { value: 'all', label: 'All' },
          ]}
        />
        {error && <Alert color="red">{error}</Alert>}
        {actions.isLoading && <Loader />}
        {actions.data && (
          <Card withBorder>
            <Table striped highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Requested</Table.Th>
                  <Table.Th>Kind</Table.Th>
                  <Table.Th>Blast radius</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th></Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {actions.data.actions.length === 0 && (
                  <Table.Tr>
                    <Table.Td colSpan={5}>
                      <Text c="dimmed" size="sm">
                        No {status === 'all' ? '' : status + ' '}actions.
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                )}
                {actions.data.actions.map((a) => (
                  <Table.Tr key={a.id}>
                    <Table.Td>
                      <Text size="sm">{a.requested_by}</Text>
                      <Text size="xs" c="dimmed">
                        {formatTime(a.created_at)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm">{KIND_LABELS[a.kind] ?? a.kind}</Text>
                      <Text size="xs" c="dimmed" ff="monospace">
                        {a.target_id.slice(0, 8)}…
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      {a.detail?.affected_instances != null ? (
                        <Text size="sm">
                          {a.detail.affected_instances} instance
                          {a.detail.affected_instances === 1 ? '' : 's'} →{' '}
                          {a.detail.share_pct}% of the fleet in restricted mode
                        </Text>
                      ) : (
                        <Text size="sm" c="dimmed">
                          —
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Badge
                        color={
                          a.status === 'pending'
                            ? 'yellow'
                            : a.status === 'approved'
                              ? 'green'
                              : 'red'
                        }
                      >
                        {a.status}
                      </Badge>
                      {a.resolved_by && (
                        <Text size="xs" c="dimmed">
                          by {a.resolved_by}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      {a.status === 'pending' && (
                        <Group gap="xs" wrap="nowrap">
                          <Button
                            size="xs"
                            onClick={() =>
                              resolve.mutate({ id: a.id, op: 'approve' })
                            }
                            loading={resolve.isPending}
                          >
                            Approve
                          </Button>
                          <Button
                            size="xs"
                            variant="light"
                            color="red"
                            onClick={() =>
                              resolve.mutate({ id: a.id, op: 'reject' })
                            }
                            loading={resolve.isPending}
                          >
                            Reject
                          </Button>
                        </Group>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
        )}
      </Stack>
    </RequireStaff>
  );
}

export const Route = createFileRoute('/admin/approvals')({
  component: AdminApprovalsPage,
});
