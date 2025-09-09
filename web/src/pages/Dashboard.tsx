import React from 'react'
import { Row, Col, Card, Statistic, Typography, Spin, Alert } from 'antd'
import {
  ScanOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  ClockCircleOutlined,
} from '@ant-design/icons'
import { useQuery } from 'react-query'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts'
import { reportApi } from '../services/api'

const { Title } = Typography

const Dashboard: React.FC = () => {
  const { data: summaryData, isLoading: summaryLoading, error: summaryError } = useQuery(
    'summary-report',
    () => reportApi.getSummaryReport(),
    {
      refetchInterval: 30000, // Refresh every 30 seconds
    }
  )

  const { data: trendData, isLoading: trendLoading } = useQuery(
    'trend-report',
    () => reportApi.getTrendReport({ days: 7 }),
    {
      refetchInterval: 60000, // Refresh every minute
    }
  )

  if (summaryLoading) {
    return (
      <div style={{ textAlign: 'center', padding: '50px' }}>
        <Spin size="large" />
      </div>
    )
  }

  if (summaryError) {
    return (
      <Alert
        message="Error loading dashboard data"
        description="Please try refreshing the page or contact support if the problem persists."
        type="error"
        showIcon
      />
    )
  }

  const summary = summaryData?.data?.summary || {}
  const severityDistribution = summaryData?.data?.severity_distribution || {}
  const toolUsage = summaryData?.data?.tool_usage || {}

  // Prepare chart data
  const severityChartData = Object.entries(severityDistribution).map(([severity, count]) => ({
    name: severity.charAt(0).toUpperCase() + severity.slice(1),
    value: count,
  }))

  const SEVERITY_COLORS = {
    Critical: '#ff4d4f',
    High: '#ff7a45',
    Medium: '#ffa940',
    Low: '#52c41a',
    Info: '#1890ff',
  }

  // Prepare trend chart data
  const trendChartData = trendData?.data?.execution_trend
    ? Object.entries(trendData.data.execution_trend).map(([date, count]) => ({
        date,
        executions: count,
      }))
    : []

  return (
    <div>
      <Title level={2}>Dashboard</Title>
      
      {/* Summary Statistics */}
      <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Total Executions"
              value={summary.total_executions || 0}
              prefix={<ScanOutlined />}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Completed"
              value={summary.completed_executions || 0}
              prefix={<CheckCircleOutlined />}
              valueStyle={{ color: '#3f8600' }}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Failed"
              value={summary.failed_executions || 0}
              prefix={<ExclamationCircleOutlined />}
              valueStyle={{ color: '#cf1322' }}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Success Rate"
              value={summary.success_rate || 0}
              suffix="%"
              prefix={<ClockCircleOutlined />}
              valueStyle={{ color: summary.success_rate >= 80 ? '#3f8600' : '#cf1322' }}
            />
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Total Results"
              value={summary.total_results || 0}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Recent Executions"
              value={summary.recent_executions || 0}
              suffix="(7 days)"
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="Critical Findings"
              value={severityDistribution.critical || 0}
              valueStyle={{ color: '#cf1322' }}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} md={6}>
          <Card>
            <Statistic
              title="High Findings"
              value={severityDistribution.high || 0}
              valueStyle={{ color: '#ff7a45' }}
            />
          </Card>
        </Col>
      </Row>

      {/* Charts */}
      <Row gutter={[16, 16]}>
        <Col xs={24} lg={12}>
          <Card title="Execution Trend (Last 7 Days)" className="dashboard-card">
            {trendLoading ? (
              <div style={{ textAlign: 'center', padding: '50px' }}>
                <Spin />
              </div>
            ) : (
              <ResponsiveContainer width="100%" height={300}>
                <LineChart data={trendChartData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="date" />
                  <YAxis />
                  <Tooltip />
                  <Line
                    type="monotone"
                    dataKey="executions"
                    stroke="#1890ff"
                    strokeWidth={2}
                  />
                </LineChart>
              </ResponsiveContainer>
            )}
          </Card>
        </Col>
        
        <Col xs={24} lg={12}>
          <Card title="Severity Distribution" className="dashboard-card">
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={severityChartData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                  outerRadius={80}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {severityChartData.map((entry, index) => (
                    <Cell
                      key={`cell-${index}`}
                      fill={SEVERITY_COLORS[entry.name as keyof typeof SEVERITY_COLORS] || '#8884d8'}
                    />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </Card>
        </Col>
      </Row>

      {/* Tool Usage */}
      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24}>
          <Card title="Tool Usage Statistics" className="dashboard-card">
            <Row gutter={[16, 16]}>
              {Object.entries(toolUsage).map(([tool, count]) => (
                <Col xs={24} sm={12} md={8} lg={6} key={tool}>
                  <Card size="small">
                    <Statistic
                      title={tool.charAt(0).toUpperCase() + tool.slice(1)}
                      value={count as number}
                      suffix="results"
                    />
                  </Card>
                </Col>
              ))}
            </Row>
          </Card>
        </Col>
      </Row>
    </div>
  )
}

export default Dashboard