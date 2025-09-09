import React, { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import {
  Card,
  Descriptions,
  Table,
  Tag,
  Button,
  Space,
  Typography,
  Tabs,
  Alert,
  Spin,
  Collapse,
  Badge,
} from 'antd'
import {
  ArrowLeftOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { useQuery, useMutation } from 'react-query'
import dayjs from 'dayjs'
import { scanApi } from '../services/api'

const { Title, Text } = Typography
const { Panel } = Collapse

interface ScanExecution {
  id: number
  status: string
  started_at: string
  completed_at: string
  results_count: number
  duration_seconds: number
  error_message?: string
}

interface ScanResult {
  id: number
  target: string
  tool: string
  timestamp: string
  findings: any[]
  severity: string
  metadata: any
}

const ScanDetails: React.FC = () => {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [activeTab, setActiveTab] = useState('executions')

  const { data: scanData, isLoading: scanLoading } = useQuery(
    ['scan', id],
    () => scanApi.getScan(Number(id)),
    {
      enabled: !!id,
    }
  )

  const { data: executionsData, isLoading: executionsLoading } = useQuery(
    ['scan-executions', id],
    () => scanApi.getScanExecutions(Number(id)),
    {
      enabled: !!id,
      refetchInterval: 5000, // Refresh every 5 seconds
    }
  )

  const { data: resultsData, isLoading: resultsLoading } = useQuery(
    ['scan-results', id],
    () => scanApi.getScanResults(Number(id)),
    {
      enabled: !!id && activeTab === 'results',
    }
  )

  const triggerMutation = useMutation(
    () => scanApi.triggerScan(Number(id)),
    {
      onSuccess: () => {
        // Refresh executions data
        // queryClient.invalidateQueries(['scan-executions', id])
      },
    }
  )

  if (scanLoading) {
    return (
      <div style={{ textAlign: 'center', padding: '50px' }}>
        <Spin size="large" />
      </div>
    )
  }

  if (!scanData?.data) {
    return (
      <Alert
        message="Scan job not found"
        type="error"
        showIcon
      />
    )
  }

  const scan = scanData.data

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'completed':
        return 'success'
      case 'running':
        return 'processing'
      case 'failed':
        return 'error'
      case 'pending':
        return 'warning'
      default:
        return 'default'
    }
  }

  const getSeverityColor = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case 'critical':
        return 'red'
      case 'high':
        return 'orange'
      case 'medium':
        return 'gold'
      case 'low':
        return 'green'
      case 'info':
        return 'blue'
      default:
        return 'default'
    }
  }

  const executionColumns = [
    {
      title: 'ID',
      dataIndex: 'id',
      key: 'id',
      width: 80,
    },
    {
      title: 'Status',
      dataIndex: 'status',
      key: 'status',
      render: (status: string) => (
        <Tag color={getStatusColor(status)}>{status.toUpperCase()}</Tag>
      ),
    },
    {
      title: 'Started',
      dataIndex: 'started_at',
      key: 'started_at',
      render: (date: string) => date ? dayjs(date).format('YYYY-MM-DD HH:mm:ss') : '-',
    },
    {
      title: 'Completed',
      dataIndex: 'completed_at',
      key: 'completed_at',
      render: (date: string) => date ? dayjs(date).format('YYYY-MM-DD HH:mm:ss') : '-',
    },
    {
      title: 'Duration',
      dataIndex: 'duration_seconds',
      key: 'duration_seconds',
      render: (duration: number) => duration ? `${duration.toFixed(1)}s` : '-',
    },
    {
      title: 'Results',
      dataIndex: 'results_count',
      key: 'results_count',
    },
    {
      title: 'Error',
      dataIndex: 'error_message',
      key: 'error_message',
      render: (error: string) => error ? (
        <Text type="danger" ellipsis={{ tooltip: error }}>
          {error}
        </Text>
      ) : '-',
    },
  ]

  const resultColumns = [
    {
      title: 'Target',
      dataIndex: 'target',
      key: 'target',
    },
    {
      title: 'Tool',
      dataIndex: 'tool',
      key: 'tool',
      render: (tool: string) => <Tag color="blue">{tool}</Tag>,
    },
    {
      title: 'Severity',
      dataIndex: 'severity',
      key: 'severity',
      render: (severity: string) => (
        <Tag color={getSeverityColor(severity)}>
          {severity?.toUpperCase() || 'UNKNOWN'}
        </Tag>
      ),
    },
    {
      title: 'Findings',
      dataIndex: 'findings',
      key: 'findings',
      render: (findings: any[]) => (
        <Badge count={findings?.length || 0} />
      ),
    },
    {
      title: 'Timestamp',
      dataIndex: 'timestamp',
      key: 'timestamp',
      render: (date: string) => dayjs(date).format('YYYY-MM-DD HH:mm:ss'),
    },
  ]

  const expandedRowRender = (record: ScanResult) => {
    if (!record.findings || record.findings.length === 0) {
      return <Text type="secondary">No findings</Text>
    }

    return (
      <Collapse size="small">
        {record.findings.map((finding, index) => (
          <Panel
            header={
              <Space>
                <Tag color={getSeverityColor(finding.severity)}>
                  {finding.severity?.toUpperCase() || 'UNKNOWN'}
                </Tag>
                <Text>{finding.description || finding.type}</Text>
              </Space>
            }
            key={index}
          >
            <pre style={{ fontSize: '12px', margin: 0 }}>
              {JSON.stringify(finding, null, 2)}
            </pre>
          </Panel>
        ))}
      </Collapse>
    )
  }

  const tabItems = [
    {
      key: 'executions',
      label: 'Executions',
      children: (
        <Table
          columns={executionColumns}
          dataSource={executionsData?.data?.items || []}
          loading={executionsLoading}
          rowKey="id"
          pagination={{
            total: executionsData?.data?.total || 0,
            pageSize: executionsData?.data?.size || 20,
            current: executionsData?.data?.page || 1,
          }}
        />
      ),
    },
    {
      key: 'results',
      label: 'Results',
      children: (
        <Table
          columns={resultColumns}
          dataSource={resultsData?.data?.items || []}
          loading={resultsLoading}
          rowKey="id"
          expandable={{
            expandedRowRender,
            rowExpandable: (record) => record.findings && record.findings.length > 0,
          }}
          pagination={{
            total: resultsData?.data?.total || 0,
            pageSize: resultsData?.data?.size || 20,
            current: resultsData?.data?.page || 1,
          }}
        />
      ),
    },
  ]

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <Space>
          <Button
            icon={<ArrowLeftOutlined />}
            onClick={() => navigate('/scans')}
          >
            Back to Scans
          </Button>
          <Title level={2} style={{ margin: 0 }}>
            {scan.name}
          </Title>
        </Space>
        <Space>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => window.location.reload()}
          >
            Refresh
          </Button>
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            onClick={() => triggerMutation.mutate()}
            loading={triggerMutation.isLoading}
            disabled={!scan.is_active}
          >
            Trigger Scan
          </Button>
        </Space>
      </div>

      <Card style={{ marginBottom: 16 }}>
        <Descriptions title="Scan Job Details" bordered column={2}>
          <Descriptions.Item label="Name">{scan.name}</Descriptions.Item>
          <Descriptions.Item label="Status">
            <Tag color={scan.is_active ? 'green' : 'red'}>
              {scan.is_active ? 'Active' : 'Inactive'}
            </Tag>
          </Descriptions.Item>
          <Descriptions.Item label="Description">
            {scan.description || 'No description'}
          </Descriptions.Item>
          <Descriptions.Item label="Scan Type">
            <Tag color="blue">{scan.scan_type}</Tag>
          </Descriptions.Item>
          <Descriptions.Item label="Targets">
            <Space direction="vertical" size="small">
              {scan.targets.map((target: string, index: number) => (
                <Tag key={index}>{target}</Tag>
              ))}
            </Space>
          </Descriptions.Item>
          <Descriptions.Item label="Tools">
            <Space>
              {scan.tools.map((tool: string) => (
                <Tag key={tool} color="green">{tool}</Tag>
              ))}
            </Space>
          </Descriptions.Item>
          <Descriptions.Item label="Schedule">
            {scan.schedule || 'Manual'}
          </Descriptions.Item>
          <Descriptions.Item label="Created">
            {dayjs(scan.created_at).format('YYYY-MM-DD HH:mm:ss')}
          </Descriptions.Item>
        </Descriptions>
      </Card>

      <Card>
        <Tabs
          activeKey={activeTab}
          onChange={setActiveTab}
          items={tabItems}
        />
      </Card>
    </div>
  )
}

export default ScanDetails