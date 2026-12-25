package provider

import "context"

// Training runs (CAP-AIC-011, CAP-AIC-012). The training code runs in the isolated build
// sandbox with no network and no credentials; it writes metrics and model files to its output
// directory. The worker then records the run in an experiment tracker and, when the gate
// passes, registers the model files as a new model version.

// TrainingRecord is one finished sandbox run to record.
type TrainingRecord struct {
	Experiment string             `json:"experiment"`
	RunName    string             `json:"run_name"`
	Params     map[string]string  `json:"params"`
	Metrics    map[string]float64 `json:"metrics"`
	Tags       map[string]string  `json:"tags"`
	Succeeded  bool               `json:"succeeded"`
	StartMS    int64              `json:"start_ms"`
	EndMS      int64              `json:"end_ms"`
	// Files are the model files (relative path -> content), uploaded under the run's "model"
	// artifact directory.
	Files map[string][]byte `json:"-"`
	// RegisterModel, when set, registers the uploaded files as a new version of this model.
	RegisterModel string `json:"register_model,omitempty"`
}

// TrainingRecorded is what the tracker stored.
type TrainingRecorded struct {
	ExperimentID string `json:"experiment_id"`
	RunID        string `json:"run_id"`
	ArtifactURI  string `json:"artifact_uri"`
	FilesUpload  int    `json:"files_uploaded"`
	ModelVersion string `json:"model_version,omitempty"`
	VersionState string `json:"version_status,omitempty"`
}

// TrainingTracker records training runs (MLflow).
type TrainingTracker interface {
	RecordTraining(ctx context.Context, c Connection, r TrainingRecord) (*TrainingRecorded, error)
}
