#include <QApplication>
#include <QCloseEvent>
#include <QColor>
#include <QCoreApplication>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSystemTrayIcon>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QMainWindow>
#include <QWidget>
#include <QTabWidget>
#include <QElapsedTimer>
#include <QTimer>
#include <QStyle>
#include <QTableWidgetItem>

class MainWindow final : public QMainWindow {
    QLineEdit *folderEdit{};
    QLabel *summary{};
    QLabel *etaLabel{};
    QProgressBar *progress{};
    QTableWidget *results{};
    QPushButton *scanButton{};
    QPushButton *stopButton{};
    QLineEdit *canaryDirectory{};
    QLineEdit *canaryFile{};
    QLabel *canaryStatus{};
    QProcess *canaryProcess{};
    QProcess *scanProcess{};
    QSystemTrayIcon *tray{};
    QTimer *etaTimer{};
    QElapsedTimer scanClock;
    QByteArray outputBuffer;
    int latestScanned{};
    int latestTotal{};
    int latestSkipped{};

    QString appFile(const QString &name) const {
        return QDir(QCoreApplication::applicationDirPath()).filePath(name);
    }
    QString enginePath() const {
        const QString besideApp = appFile("klewi-engine.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_ENGINE");
    }
    QString canaryPath() const {
        const QString besideApp = appFile("klewi-canary.exe");
        if (QFileInfo::exists(besideApp)) return besideApp;
        return qEnvironmentVariable("KLEWI_CANARY");
    }
    void chooseFolder() {
        const QString selected = QFileDialog::getExistingDirectory(this, "Select folder to scan");
        if (!selected.isEmpty()) folderEdit->setText(selected);
    }
    QString formatDuration(double seconds) const {
        const int value = qMax(0, static_cast<int>(seconds));
        if (value < 60) return QString("%1 sec").arg(value);
        return QString("%1 min %2 sec").arg(value / 60).arg(value % 60);
    }
    void updateEta() {
        if (!scanProcess || scanProcess->state() == QProcess::NotRunning) return;
        if (latestTotal <= 0) {
            etaLabel->setText("Estimating scan time...");
            return;
        }
        const double elapsed = scanClock.elapsed() / 1000.0;
        const double rate = latestScanned > 0 ? latestScanned / qMax(0.1, elapsed) : 0.0;
        const int remaining = qMax(0, latestTotal - latestScanned);
        const QString eta = rate > 0.0 ? formatDuration(remaining / rate) : "Calculating...";
        etaLabel->setText(QString("Elapsed: %1   Estimated remaining: %2   Speed: %3 files/sec")
            .arg(formatDuration(elapsed), eta, rate > 0.0 ? QString::number(rate, 'f', 1) : "—"));
    }
    void handleOutputLine(const QByteArray &line) {
        QJsonParseError error;
        const auto doc = QJsonDocument::fromJson(line, &error);
        if (error.error != QJsonParseError::NoError || !doc.isObject()) return;
        const QJsonObject object = doc.object();
        const QString type = object.value("type").toString();
        if (type == "progress") {
            latestScanned = object.value("scanned").toInt();
            latestTotal = object.value("total").toInt();
            latestSkipped = object.value("skipped").toInt();
            progress->setRange(0, qMax(1, latestTotal));
            progress->setValue(latestScanned);
            summary->setText(QString("Checking files: %1 / %2   Skipped: %3")
                .arg(latestScanned).arg(latestTotal).arg(latestSkipped));
            updateEta();
            return;
        }
        if (type != "report") return;
        latestScanned = object.value("scanned").toInt();
        latestSkipped = object.value("skipped").toInt();
        const QJsonArray findings = object.value("findings").toArray();
        summary->setText(QString("Checked: %1   Marked: %2   Skipped: %3")
            .arg(latestScanned).arg(object.value("flagged").toInt()).arg(latestSkipped));
        progress->setRange(0, 1);
        progress->setValue(1);
        etaLabel->setText("Scan completed in " + formatDuration(scanClock.elapsed() / 1000.0));
        results->setRowCount(0);
        for (const QJsonValue &value : findings) {
            const QJsonObject item = value.toObject();
            QStringList reasons;
            for (const QJsonValue &reason : item.value("reasons").toArray()) reasons << reason.toString();
            const int row = results->rowCount();
            results->insertRow(row);
            const QString status = item.value("status").toString();
            const QString category = item.value("category").toString();
            const QString score = QString::number(item.value("score").toInt()) + "/100";
            const QStringList cells{status, category, score, item.value("path").toString(),
                item.value("sha256").toString(), reasons.join("; ")};
            for (int column = 0; column < cells.size(); ++column) {
                auto *cell = new QTableWidgetItem(cells[column]);
                if (column == 0 && (status == "DANGEROUS" || status == "THREAT_TEST"))
                    cell->setForeground(QColor("#ff5c68"));
                else if (column == 0 && status == "SUSPICIOUS")
                    cell->setForeground(QColor("#fbbf24"));
                results->setItem(row, column, cell);
            }
        }
    }
    void readScanOutput() {
        outputBuffer += scanProcess->readAllStandardOutput();
        while (true) {
            const qsizetype newline = outputBuffer.indexOf('\n');
            if (newline < 0) break;
            const QByteArray line = outputBuffer.left(newline).trimmed();
            outputBuffer.remove(0, newline + 1);
            if (!line.isEmpty()) handleOutputLine(line);
        }
    }
    void finishScan(int exitCode, QProcess::ExitStatus exitStatus) {
        readScanOutput();
        if (!outputBuffer.trimmed().isEmpty()) handleOutputLine(outputBuffer.trimmed());
        outputBuffer.clear();
        etaTimer->stop();
        scanButton->setEnabled(true);
        scanButton->setText("Start scan");
        stopButton->setEnabled(false);
        scanProcess->deleteLater();
        scanProcess = nullptr;
        if (exitStatus != QProcess::NormalExit || exitCode != 0) {
            summary->setText("Scan failed. Check the engine and folder permissions.");
            QMessageBox::critical(this, "Scan error", "The scanning engine stopped unexpectedly.");
        }
    }
    void scanFolder() {
        const QString target = folderEdit->text().trimmed();
        if (target.isEmpty() || !QDir(target).exists()) {
            QMessageBox::warning(this, "Klewi Antivirus", "Choose an existing folder first."); return;
        }
        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) {
            QMessageBox::critical(this, "Rust engine not found",
                "Place klewi-engine.exe beside KlewiAntivirus.exe or set KLEWI_ENGINE."); return;
        }
        if (scanProcess) return;
        results->setRowCount(0);
        latestScanned = latestTotal = latestSkipped = 0;
        outputBuffer.clear();
        progress->setRange(0, 0);
        summary->setText("Counting files...");
        etaLabel->setText("Preparing scan...");
        scanButton->setEnabled(false);
        scanButton->setText("Scanning...");
        stopButton->setEnabled(true);
        scanClock.start();
        scanProcess = new QProcess(this);
        connect(scanProcess, &QProcess::readyReadStandardOutput, this, [this] { readScanOutput(); });
        connect(scanProcess, &QProcess::readyReadStandardError, this, [this] {
            const QString error = QString::fromUtf8(scanProcess->readAllStandardError()).trimmed();
            if (!error.isEmpty()) etaLabel->setText(error);
        });
        connect(scanProcess, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus status) { finishScan(code, status); });
        scanProcess->start(engine, {target});
        etaTimer->start(500);
    }
    void stopScan() {
        if (scanProcess && scanProcess->state() != QProcess::NotRunning) {
            scanProcess->terminate();
            QTimer::singleShot(2000, this, [this] {
                if (scanProcess && scanProcess->state() != QProcess::NotRunning)
                    scanProcess->kill();
            });
        }
    }
    void createCanary() {
        const QString tool = canaryPath(), dir = canaryDirectory->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool)) {
            QMessageBox::critical(this, "Canary tool not found", "Place klewi-canary.exe beside KlewiAntivirus.exe."); return;
        }
        if (dir.isEmpty()) { QMessageBox::warning(this, "Canary Wallet", "Choose a folder first."); return; }
        QProcess process; process.start(tool, {"create", dir});
        if (!process.waitForStarted(5000) || !process.waitForFinished(10000) || process.exitCode() != 0) {
            QMessageBox::warning(this, "Canary Wallet", QString::fromUtf8(process.readAllStandardError())); return;
        }
        canaryFile->setText(QDir(dir).filePath("wallet.dat"));
        canaryStatus->setText("Test decoy created. It contains no wallet keys or funds.");
        QMessageBox::information(this, "Canary Wallet",
            "Harmless wallet.dat test decoy created. It is not a real cryptocurrency wallet.");
    }
    void startCanaryWatch() {
        const QString tool = canaryPath(), file = canaryFile->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || !QFileInfo::exists(file)) {
            QMessageBox::warning(this, "Canary Wallet", "Create or select an existing test wallet.dat first."); return;
        }
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) return;
        canaryProcess = new QProcess(this);
        connect(canaryProcess, &QProcess::readyReadStandardOutput, this, [this] {
            const QString out = QString::fromUtf8(canaryProcess->readAllStandardOutput()).trimmed();
            if (out.contains("CANARY_TRIGGERED")) canaryStatus->setText("CANARY TRIGGERED — check klewi-canary-events.jsonl");
            else if (out.contains("WATCHING")) canaryStatus->setText("Monitoring changes/deletion. Read-only opens are not detected.");
        });
        connect(canaryProcess, &QProcess::readyReadStandardError, this, [this] {
            canaryStatus->setText(QString::fromUtf8(canaryProcess->readAllStandardError()).trimmed());
        });
        canaryProcess->start(tool, {"watch", file});
        if (!canaryProcess->waitForStarted(5000)) { canaryStatus->setText("Could not start canary monitor."); return; }
        canaryStatus->setText("Starting canary monitor...");
    }
    void stopCanaryWatch() {
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) {
            canaryProcess->terminate();
            if (!canaryProcess->waitForFinished(2000)) canaryProcess->kill();
        }
        if (canaryStatus) canaryStatus->setText("Canary monitor stopped.");
    }
    void quitApplication() {
        stopCanaryWatch();
        if (scanProcess && scanProcess->state() != QProcess::NotRunning) {
            scanProcess->disconnect(this);
            scanProcess->kill();
            scanProcess->waitForFinished(1500);
            scanProcess = nullptr;
        }
        qApp->quit();
    }
    void setupTray() {
        tray = new QSystemTrayIcon(this);
        tray->setIcon(style()->standardIcon(QStyle::SP_ComputerIcon));
        tray->setToolTip("Klewi Antivirus");
        auto *menu = new QMenu(this);
        auto *openAction = menu->addAction("Open Klewi Antivirus");
        auto *quitAction = menu->addAction("Exit Klewi Antivirus");
        connect(openAction, &QAction::triggered, this, [this] { showNormal(); raise(); activateWindow(); });
        connect(quitAction, &QAction::triggered, this, [this] { quitApplication(); });
        tray->setContextMenu(menu);
        connect(tray, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                showNormal(); raise(); activateWindow();
            }
        });
        tray->show();
    }
protected:
    void closeEvent(QCloseEvent *event) override {
        if (tray && QSystemTrayIcon::isSystemTrayAvailable() && tray->isVisible()) {
            hide();
            tray->showMessage("Klewi Antivirus", "Still running in the system tray.",
                QSystemTrayIcon::Information, 2500);
            event->ignore();
            return;
        }
        event->ignore();
        QMessageBox::information(this, "Klewi Antivirus",
            "The system tray is unavailable. Use the Exit command in the app to close it.");
    }
public:
    MainWindow() {
        setWindowTitle("Klewi Antivirus"); resize(1180, 740);
        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);
        auto *heading = new QLabel("Klewi Antivirus");
        QFont hf = heading->font(); hf.setPointSize(23); hf.setBold(true); heading->setFont(hf);
        auto *subtitle = new QLabel("Rust detection engine  •  Qt 6  •  Windows 10/11");
        subtitle->setStyleSheet("color:#94a3b8;");
        auto *tabs = new QTabWidget(this);
        auto *scanTab = new QWidget(); auto *scanLayout = new QVBoxLayout(scanTab);
        auto *pathRow = new QHBoxLayout(); folderEdit = new QLineEdit();
        folderEdit->setPlaceholderText("Choose a folder to scan...");
        auto *browse = new QPushButton("Browse");
        connect(browse, &QPushButton::clicked, this, [this] { chooseFolder(); });
        pathRow->addWidget(folderEdit, 1); pathRow->addWidget(browse);
        auto *buttons = new QHBoxLayout();
        scanButton = new QPushButton("Start scan"); scanButton->setMinimumHeight(42);
        stopButton = new QPushButton("Stop scan"); stopButton->setEnabled(false);
        connect(scanButton, &QPushButton::clicked, this, [this] { scanFolder(); });
        connect(stopButton, &QPushButton::clicked, this, [this] { stopScan(); });
        buttons->addWidget(scanButton); buttons->addWidget(stopButton);
        summary = new QLabel("Ready. Select a folder to scan.");
        progress = new QProgressBar(); progress->setTextVisible(true);
        etaLabel = new QLabel("Estimated time will appear during scanning.");
        results = new QTableWidget(0, 6);
        results->setHorizontalHeaderLabels({"Verdict", "Category", "Risk", "File", "SHA-256", "Reason"});
        results->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
        results->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
        results->setWordWrap(false);
        scanLayout->addLayout(pathRow); scanLayout->addLayout(buttons);
        scanLayout->addWidget(summary); scanLayout->addWidget(progress); scanLayout->addWidget(etaLabel);
        scanLayout->addWidget(results, 1);
        tabs->addTab(scanTab, "Protection");

        auto *canaryTab = new QWidget(); auto *cl = new QVBoxLayout(canaryTab);
        auto *info = new QLabel("Create a harmless wallet.dat decoy and monitor it for modification or deletion.\n"
            "It contains no private keys, seed phrase, wallet database, or funds.\n"
            "Read-only file opens are not detected by this lightweight monitor.");
        info->setWordWrap(true); canaryDirectory = new QLineEdit();
        canaryDirectory->setPlaceholderText("Folder where the test wallet.dat will be created...");
        auto *choose = new QPushButton("Choose folder");
        connect(choose, &QPushButton::clicked, this, [this] {
            const QString d = QFileDialog::getExistingDirectory(this, "Choose canary folder");
            if (!d.isEmpty()) canaryDirectory->setText(d);
        });
        auto *dirRow = new QHBoxLayout(); dirRow->addWidget(canaryDirectory, 1); dirRow->addWidget(choose);
        auto *create = new QPushButton("Create fake wallet.dat");
        connect(create, &QPushButton::clicked, this, [this] { createCanary(); });
        canaryFile = new QLineEdit(); canaryFile->setPlaceholderText("Path to wallet.dat test decoy...");
        auto *watch = new QPushButton("Start monitor"); auto *stop = new QPushButton("Stop monitor");
        connect(watch, &QPushButton::clicked, this, [this] { startCanaryWatch(); });
        connect(stop, &QPushButton::clicked, this, [this] { stopCanaryWatch(); });
        auto *watchRow = new QHBoxLayout(); watchRow->addWidget(watch); watchRow->addWidget(stop);
        canaryStatus = new QLabel("Canary Wallet is idle."); canaryStatus->setWordWrap(true);
        cl->addWidget(info); cl->addLayout(dirRow); cl->addWidget(create);
        cl->addWidget(canaryFile); cl->addLayout(watchRow); cl->addWidget(canaryStatus); cl->addStretch(1);
        tabs->addTab(canaryTab, "Canary Wallet");
        layout->addWidget(heading); layout->addWidget(subtitle); layout->addWidget(tabs, 1);
        setCentralWidget(central);
        etaTimer = new QTimer(this);
        connect(etaTimer, &QTimer::timeout, this, [this] { updateEta(); });
        setupTray();
        setStyleSheet("QMainWindow,QWidget{background:#111827;color:#e5e7eb;}"
            "QLineEdit,QTableWidget{background:#1f2937;border:1px solid #374151;padding:7px;}"
            "QPushButton{background:#2563eb;border:0;border-radius:7px;padding:10px 16px;color:white;}"
            "QPushButton:hover{background:#1d4ed8;}"
            "QHeaderView::section{background:#273449;padding:7px;border:0;}"
            "QTabWidget::pane{border:1px solid #374151;}"
            "QTabBar::tab{background:#1f2937;padding:10px 18px;margin-right:3px;}"
            "QTabBar::tab:selected{background:#2563eb;}"
            "QProgressBar{background:#1f2937;border:1px solid #374151;border-radius:5px;text-align:center;}"
            "QProgressBar::chunk{background:#2563eb;border-radius:4px;}");
    }
    ~MainWindow() override { stopCanaryWatch(); }
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QApplication::setQuitOnLastWindowClosed(false);
    MainWindow window;
    window.show();
    return app.exec();
}
