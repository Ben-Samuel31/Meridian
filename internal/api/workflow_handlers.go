package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/probe"
)

type WorkflowStep struct {
	Name           string `json:"name"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Body           string `json:"body"`
	SaveAs         string `json:"save_as"`
	ExpectedStatus int    `json:"expected_status"`
}

func (s *Server) listWorkflows(c *gin.Context) {
	workflows, err := s.db.ListWorkflows(c)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not load workflows"})
		return
	}
	out := []gin.H{}
	for _, w := range workflows {
		out = append(out, gin.H{"id": w.ID, "target_id": w.TargetID, "target_name": w.TargetName, "name": w.Name, "steps": json.RawMessage(w.Steps), "created_at": w.CreatedAt})
	}
	c.JSON(200, out)
}

func (s *Server) createWorkflow(c *gin.Context) {
	var in struct {
		TargetID string         `json:"target_id"`
		Name     string         `json:"name"`
		Steps    []WorkflowStep `json:"steps"`
	}
	if c.ShouldBindJSON(&in) != nil || strings.TrimSpace(in.Name) == "" || len(in.Steps) == 0 {
		c.JSON(400, gin.H{"error": "target_id, name, and at least one step are required"})
		return
	}
	tid, err := uuid.Parse(in.TargetID)
	if err != nil {
		c.JSON(400, gin.H{"error": "target_id must be a UUID"})
		return
	}
	for _, step := range in.Steps {
		if step.Path == "" {
			c.JSON(400, gin.H{"error": "every workflow step needs a path"})
			return
		}
	}
	t, err := s.target(c, tid)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not save workflow"})
		return
	}
	if t.Type == probe.TypeCentralWatch {
		c.JSON(400, gin.H{"error": "workflows cannot run against a CentralWatch target"})
		return
	}
	steps, _ := json.Marshal(in.Steps)
	id, err := s.db.CreateWorkflow(c, tid, strings.TrimSpace(in.Name), steps)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not save workflow"})
		return
	}
	c.JSON(201, gin.H{"id": id})
}

func (s *Server) deleteWorkflow(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	deleted, err := s.db.DeleteWorkflow(c, id)
	if err != nil {
		c.JSON(500, gin.H{"error": "could not delete workflow"})
		return
	}
	if deleted == 0 {
		c.JSON(404, gin.H{"error": "workflow not found"})
		return
	}
	c.Status(204)
}

func (s *Server) runWorkflow(c *gin.Context) {
	id, ok := parseID(c)
	if !ok {
		return
	}
	tid, raw, err := s.db.Workflow(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "workflow not found"})
		return
	}
	var steps []WorkflowStep
	if json.Unmarshal(raw, &steps) != nil {
		c.JSON(500, gin.H{"error": "workflow is invalid"})
		return
	}
	t, err := s.target(c, tid)
	if err != nil {
		c.JSON(404, gin.H{"error": "target not found"})
		return
	}
	if t.Type == probe.TypeCentralWatch {
		c.JSON(409, gin.H{"error": probe.ErrAgentOnly.Error()})
		return
	}
	started := time.Now().UTC()
	vars := map[string]string{}
	results := []gin.H{}
	status := "pass"
	for i, step := range steps {
		method := step.Method
		if method == "" {
			method = "GET"
		}
		path := replaceVars(step.Path, vars)
		endpoint := strings.TrimRight(t.BaseURL, "/") + "/" + strings.TrimLeft(path, "/")
		req, err := http.NewRequestWithContext(c, method, endpoint, strings.NewReader(replaceVars(step.Body, vars)))
		if err != nil {
			status = "fail"
			results = append(results, gin.H{"step": i + 1, "name": step.Name, "status": "fail", "error": err.Error()})
			break
		}
		if step.Body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := s.client.Do(req)
		if err != nil {
			status = "fail"
			results = append(results, gin.H{"step": i + 1, "name": step.Name, "status": "fail", "error": err.Error()})
			break
		}
		var data map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&data)
		resp.Body.Close()
		expected := step.ExpectedStatus
		if expected == 0 {
			expected = 200
		}
		if resp.StatusCode != expected {
			status = "fail"
			results = append(results, gin.H{"step": i + 1, "name": step.Name, "status": "fail", "expected_status": expected, "actual_status": resp.StatusCode})
			break
		}
		if step.SaveAs != "" {
			for k, v := range data {
				vars[step.SaveAs+"."+k] = fmt.Sprint(v)
			}
		}
		results = append(results, gin.H{"step": i + 1, "name": step.Name, "status": "pass", "status_code": resp.StatusCode})
	}
	finished := time.Now().UTC()
	encoded, _ := json.Marshal(results)
	s.db.RecordWorkflowRun(c, id, started, finished, status, encoded)
	c.JSON(201, gin.H{"workflow_id": id, "status": status, "started_at": started, "finished_at": finished, "results": results})
}

func replaceVars(value string, vars map[string]string) string {
	for key, item := range vars {
		value = strings.ReplaceAll(value, "{{"+key+"}}", item)
	}
	return value
}
