def test_api_exam(client):
    """测试 API 健康检查"""
    response = client.get('/exam')
    assert response.status_code == 200
