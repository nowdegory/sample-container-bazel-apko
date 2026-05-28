package main

import (
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

func main() {
	logrus.SetFormatter(&logrus.JSONFormatter{})
	logrus.WithField("run_id", uuid.New().String()).Info("Hello from Bazel + apko!")
}
