import axios from 'axios'
import { message } from 'antd'

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || '',
  timeout: 30000,
})

// Request interceptor
api.interceptors.request.use(
  (config) => {
    return config
  },
  (error) => {
    return Promise.reject(error)
  }
)

// Response interceptor
api.interceptors.response.use(
  (response) => {
    return response
  },
  (error) => {
    if (error.response?.status === 401) {
      // Handle unauthorized - redirect to login
      const authStore = JSON.parse(localStorage.getItem('auth-storage') || '{}')
      if (authStore.state?.isAuthenticated) {
        message.error('Session expired. Please login again.')
        localStorage.removeItem('auth-storage')
        window.location.href = '/login'
      }
    } else if (error.response?.status >= 500) {
      message.error('Server error. Please try again later.')
    } else if (error.response?.data?.message) {
      message.error(error.response.data.message)
    } else if (error.message) {
      message.error(error.message)
    }
    
    return Promise.reject(error)
  }
)

// API service functions
export const scanApi = {
  // Scan Jobs
  getScans: (params?: any) => api.get('/api/scans', { params }),
  getScan: (id: number) => api.get(`/api/scans/${id}`),
  createScan: (data: any) => api.post('/api/scans', data),
  updateScan: (id: number, data: any) => api.patch(`/api/scans/${id}`, data),
  deleteScan: (id: number) => api.delete(`/api/scans/${id}`),
  triggerScan: (id: number, options?: any) => api.post(`/api/scans/${id}/trigger`, { options: options || {} }),
  
  // Scan Executions
  getScanExecutions: (scanId: number, params?: any) => api.get(`/api/scans/${scanId}/executions`, { params }),
  getScanResults: (scanId: number, params?: any) => api.get(`/api/scans/${scanId}/results`, { params }),
}

export const scheduleApi = {
  getSchedules: () => api.get('/api/schedules'),
  getSchedule: (jobId: number) => api.get(`/api/schedules/${jobId}`),
  createSchedule: (data: any) => api.post('/api/schedules', data),
  updateSchedule: (jobId: number, data: any) => api.put(`/api/schedules/${jobId}`, data),
  deleteSchedule: (jobId: number) => api.delete(`/api/schedules/${jobId}`),
  pauseSchedule: (jobId: number) => api.post(`/api/schedules/${jobId}/pause`),
  resumeSchedule: (jobId: number) => api.post(`/api/schedules/${jobId}/resume`),
  triggerSchedule: (jobId: number) => api.post(`/api/schedules/${jobId}/trigger`),
  getSchedulerStats: () => api.get('/api/schedules/stats/scheduler'),
}

export const reportApi = {
  getSummaryReport: (params?: any) => api.get('/api/reports/summary', { params }),
  getVulnerabilityReport: (params?: any) => api.get('/api/reports/vulnerabilities', { params }),
  getTrendReport: (params?: any) => api.get('/api/reports/trends', { params }),
  exportData: (data: any) => api.post('/api/reports/export', data, { responseType: 'blob' }),
  getAnalytics: (metric: string) => api.get('/api/reports/analytics', { params: { metric } }),
}

export const configApi = {
  getConfig: () => api.get('/api/config'),
  updateConfig: (data: any) => api.put('/api/config', data),
  testNotification: (data: any) => api.post('/api/config/test-notification', data),
  validateConfig: () => api.get('/api/config/validation'),
  getDefaults: () => api.get('/api/config/defaults'),
  resetConfig: () => api.post('/api/config/reset'),
}

export const authApi = {
  login: (username: string, password: string) => {
    const formData = new FormData()
    formData.append('username', username)
    formData.append('password', password)
    return api.post('/auth/jwt/login', formData)
  },
  logout: () => api.post('/auth/jwt/logout'),
  getMe: () => api.get('/auth/me'),
  getUsers: (params?: any) => api.get('/auth/users', { params }),
  getUser: (id: number) => api.get(`/auth/users/${id}`),
  updateUser: (id: number, data: any) => api.patch(`/auth/users/${id}`, data),
  deleteUser: (id: number) => api.delete(`/auth/users/${id}`),
}