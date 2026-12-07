import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api';

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    let message = 'An unexpected network error occurred.';
    if (error.response) {
      const detail = error.response.data?.detail || error.response.data?.error;
      message = typeof detail === 'string' ? detail : JSON.stringify(detail);
    } else if (error.request) {
      message = 'Backend server is unreachable. Please verify that the API service is running on port 8000.';
    }
    return Promise.reject(new Error(message));
  }
);

export const api = {
  getHealth: async () => {
    const res = await apiClient.get('/health');
    return res.data;
  },

  scanUrl: async (url) => {
    const res = await apiClient.post('/scan', { url });
    return res.data;
  },

  getHistory: async ({
    page = 1,
    size = 20,
    search = '',
    status = '',
    risk_category = '',
    sort_by = 'created_at',
    sort_order = 'desc',
  } = {}) => {
    const params = { page, size, sort_by, sort_order };
    if (search) params.search = search;
    if (status) params.status = status;
    if (risk_category) params.risk_category = risk_category;

    const res = await apiClient.get('/history', { params });
    return res.data;
  },

  getScanDetails: async (scanId) => {
    const res = await apiClient.get(`/history/${scanId}`);
    return res.data;
  },

  deleteScan: async (scanId) => {
    const res = await apiClient.delete(`/history/${scanId}`);
    return res.data;
  },

  getStats: async () => {
    const res = await apiClient.get('/stats');
    return res.data;
  },

  getModelInfo: async () => {
    const res = await apiClient.get('/model-info');
    return res.data;
  },

  getExportCsvUrl: ({ search = '', status = '', risk_category = '' } = {}) => {
    const params = new URLSearchParams();
    if (search) params.append('search', search);
    if (status) params.append('status', status);
    if (risk_category) params.append('risk_category', risk_category);
    return `${API_BASE_URL}/history/export/csv?${params.toString()}`;
  },
};
