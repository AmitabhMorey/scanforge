import React, { useState } from 'react'
import {
  Table,
  Button,
  Space,
  Tag,
  Modal,
  Form,
  Input,
  Select,
  Typography,
  Card,
  Popconfirm,
  message,
  Tooltip,
} from 'antd'
import {
  PlusOutlined,
  PlayCircleOutlined,
  EditOutlined,
  DeleteOutlined,
  EyeOutlined,
} from '@ant-design/icons'
import { useQuery, useMutation, useQueryClient } from 'react-query'
import { useNavigate } from 'react-router-dom'
import { scanApi } from '../services/api'
import { useAuthStore } from '../stores/authStore'

const { Title } = Typography
const { Option } = Select
const { TextArea } = Input

interface ScanJob {
  id: number
  name: string
  description?: string
  targets: string[]
  scan_type: string
  tools: string[]
  schedule?: string
  is_active: boolean
  created_at: string
  updated_at: string
}

const Scans: React.FC = () => {
  const [isModalVisible, setIsModalVisible] = useState(false)
  const [editingJob, setEditingJob] = useState<ScanJob | null>(null)
  const [form] = Form.useForm()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { user } = useAuthStore()

  const { data: scansData, isLoading } = useQuery(
    'scans',
    () => scanApi.getScans(),
    {
      refetchInterval: 10000, // Refresh every 10 seconds
    }
  )

  const createMutation = useMutation(scanApi.createScan, {
    onSuccess: () => {
      queryClient.invalidateQueries('scans')
      setIsModalVisible(false)
      form.resetFields()
      message.success('Scan job created successfully')
    },
    onError: (error: any) => {
      message.error(error.response?.data?.detail || 'Failed to create scan job')
    },
  })

  const updateMutation = useMutation(
    ({ id, data }: { id: number; data: any }) => scanApi.updateScan(id, data),
    {
      onSuccess: () => {
        queryClient.invalidateQueries('scans')
        setIsModalVisible(false)
        setEditingJob(null)
        form.resetFields()
        message.success('Scan job updated successfully')
      },
      onError: (error: any) => {
        message.error(error.response?.data?.detail || 'Failed to update scan job')
      },
    }
  )

  const deleteMutation = useMutation(scanApi.deleteScan, {
    onSuccess: () => {
      queryClient.invalidateQueries('scans')
      message.success('Scan job deleted successfully')
    },
    onError: (error: any) => {
      message.error(error.response?.data?.detail || 'Failed to delete scan job')
    },
  })

  const triggerMutation = useMutation(
    ({ id, options }: { id: number; options?: any }) => scanApi.triggerScan(id, options),
    {
      onSuccess: () => {
        message.success('Scan triggered successfully')
      },
      onError: (error: any) => {
        message.error(error.response?.data?.detail || 'Failed to trigger scan')
      },
    }
  )

  const handleCreate = () => {
    setEditingJob(null)
    form.resetFields()
    setIsModalVisible(true)
  }

  const handleEdit = (job: ScanJob) => {
    setEditingJob(job)
    form.setFieldsValue({
      name: job.name,
      description: job.description,
      targets: job.targets.join('\n'),
      scan_type: job.scan_type,
      tools: job.tools,
    })
    setIsModalVisible(true)
  }

  const handleSubmit = async (values: any) => {
    const data = {
      ...values,
      targets: values.targets.split('\n').map((t: string) => t.trim()).filter(Boolean),
    }

    if (editingJob) {
      updateMutation.mutate({ id: editingJob.id, data })
    } else {
      createMutation.mutate(data)
    }
  }

  const handleDelete = (id: number) => {
    deleteMutation.mutate(id)
  }

  const handleTrigger = (id: number) => {
    triggerMutation.mutate({ id })
  }

  const handleView = (id: number) => {
    navigate(`/scans/${id}`)
  }

  const columns = [
    {
      title: 'Name',
      dataIndex: 'name',
      key: 'name',
      render: (text: string, record: ScanJob) => (
        <div>
          <div style={{ fontWeight: 'bold' }}>{text}</div>
          {record.description && (
            <div style={{ fontSize: '12px', color: '#666' }}>{record.description}</div>
          )}
        </div>
      ),
    },
    {
      title: 'Targets',
      dataIndex: 'targets',
      key: 'targets',
      render: (targets: string[]) => (
        <Tooltip title={targets.join(', ')}>
          <span>{targets.length} target{targets.length !== 1 ? 's' : ''}</span>
        </Tooltip>
      ),
    },
    {
      title: 'Scan Type',
      dataIndex: 'scan_type',
      key: 'scan_type',
      render: (type: string) => <Tag color="blue">{type}</Tag>,
    },
    {
      title: 'Tools',
      dataIndex: 'tools',
      key: 'tools',
      render: (tools: string[]) => (
        <Space>
          {tools.map((tool) => (
            <Tag key={tool} color="green">
              {tool}
            </Tag>
          ))}
        </Space>
      ),
    },
    {
      title: 'Status',
      dataIndex: 'is_active',
      key: 'is_active',
      render: (isActive: boolean) => (
        <Tag color={isActive ? 'green' : 'red'}>
          {isActive ? 'Active' : 'Inactive'}
        </Tag>
      ),
    },
    {
      title: 'Schedule',
      dataIndex: 'schedule',
      key: 'schedule',
      render: (schedule: string) => schedule || 'Manual',
    },
    {
      title: 'Actions',
      key: 'actions',
      render: (_, record: ScanJob) => (
        <Space>
          <Tooltip title="View Details">
            <Button
              type="text"
              icon={<EyeOutlined />}
              onClick={() => handleView(record.id)}
            />
          </Tooltip>
          <Tooltip title="Trigger Scan">
            <Button
              type="text"
              icon={<PlayCircleOutlined />}
              onClick={() => handleTrigger(record.id)}
              disabled={!record.is_active}
            />
          </Tooltip>
          <Tooltip title="Edit">
            <Button
              type="text"
              icon={<EditOutlined />}
              onClick={() => handleEdit(record)}
            />
          </Tooltip>
          <Popconfirm
            title="Are you sure you want to delete this scan job?"
            onConfirm={() => handleDelete(record.id)}
            okText="Yes"
            cancelText="No"
          >
            <Tooltip title="Delete">
              <Button type="text" icon={<DeleteOutlined />} danger />
            </Tooltip>
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <Title level={2}>Scan Jobs</Title>
        <Button type="primary" icon={<PlusOutlined />} onClick={handleCreate}>
          Create Scan Job
        </Button>
      </div>

      <Card>
        <Table
          columns={columns}
          dataSource={scansData?.data?.items || []}
          loading={isLoading}
          rowKey="id"
          pagination={{
            total: scansData?.data?.total || 0,
            pageSize: scansData?.data?.size || 20,
            current: scansData?.data?.page || 1,
            showSizeChanger: true,
            showQuickJumper: true,
            showTotal: (total, range) =>
              `${range[0]}-${range[1]} of ${total} items`,
          }}
        />
      </Card>

      <Modal
        title={editingJob ? 'Edit Scan Job' : 'Create Scan Job'}
        open={isModalVisible}
        onCancel={() => {
          setIsModalVisible(false)
          setEditingJob(null)
          form.resetFields()
        }}
        footer={null}
        width={600}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSubmit}
        >
          <Form.Item
            name="name"
            label="Name"
            rules={[{ required: true, message: 'Please enter a name' }]}
          >
            <Input placeholder="Enter scan job name" />
          </Form.Item>

          <Form.Item name="description" label="Description">
            <TextArea rows={2} placeholder="Enter description (optional)" />
          </Form.Item>

          <Form.Item
            name="targets"
            label="Targets"
            rules={[{ required: true, message: 'Please enter targets' }]}
          >
            <TextArea
              rows={4}
              placeholder="Enter targets (one per line)&#10;Examples:&#10;192.168.1.1&#10;192.168.1.0/24&#10;example.com"
            />
          </Form.Item>

          <Form.Item
            name="scan_type"
            label="Scan Type"
            rules={[{ required: true, message: 'Please select a scan type' }]}
          >
            <Select placeholder="Select scan type">
              <Option value="tcp_syn">TCP SYN</Option>
              <Option value="tcp_connect">TCP Connect</Option>
              <Option value="udp">UDP</Option>
              <Option value="service_detection">Service Detection</Option>
              <Option value="os_detection">OS Detection</Option>
              <Option value="script_scan">Script Scan</Option>
              <Option value="ping_scan">Ping Scan</Option>
              <Option value="comprehensive">Comprehensive</Option>
              <Option value="host_lookup">Host Lookup</Option>
              <Option value="vulnerability_scan">Vulnerability Scan</Option>
            </Select>
          </Form.Item>

          <Form.Item
            name="tools"
            label="Tools"
            rules={[{ required: true, message: 'Please select at least one tool' }]}
          >
            <Select mode="multiple" placeholder="Select tools">
              <Option value="nmap">Nmap</Option>
              <Option value="shodan">Shodan</Option>
            </Select>
          </Form.Item>

          <Form.Item>
            <Space>
              <Button
                type="primary"
                htmlType="submit"
                loading={createMutation.isLoading || updateMutation.isLoading}
              >
                {editingJob ? 'Update' : 'Create'}
              </Button>
              <Button
                onClick={() => {
                  setIsModalVisible(false)
                  setEditingJob(null)
                  form.resetFields()
                }}
              >
                Cancel
              </Button>
            </Space>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}

export default Scans