#include <QApplication>
#include <QCloseEvent>
#include <QColor>
#include <QCoreApplication>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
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
#include <QAction>

class MainWindow final : public QMainWindow {
    QLineEdit *targetEdit{};
    QLabel *summary{};
    QLabel *etaLabel{};
    QLabel *stateLabel{};
    QProgressBar *progress{};
    QTableWidget *results{};
    QPushButton *fileButton{};
    QPushButton *folderButton{};
    QPushButton *processButton{};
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
    QString currentScope;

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
    QString formatDuration(double seconds) const {
        const int value = qMax(0, static_cast<int>(seconds));
        if (value < 60) return QString("%1 s").arg(value);
        return QString("%1 min %2 s").arg(value / 60).arg(value % 60);
    }
    void setScanButtons(bool enabled) {
        fileButton->setEnabled(enabled);
        folderButton->setEnabled(enabled);
        processButton->setEnabled(enabled);
        stopButton->setEnabled(!enabled);
    }
    void updateEta() {
        if (!scanProcess || scanProcess->state() == QProcess::NotRunning) return;
        if (latestTotal <= 0) {
            etaLabel->setText("Підрахунок об'єктів…");
            return;
        }
        const double elapsed = scanClock.elapsed() / 1000.0;
        const double rate = latestScanned > 0 ? latestScanned / qMax(0.1, elapsed) : 0.0;
        const int remaining = qMax(0, latestTotal - latestScanned);
        const QString eta = rate > 0.0 ? formatDuration(remaining / rate) : "обчислення…";
        etaLabel->setText(QString("Минуло %1 · залишилось ~%2 · %3 об'єктів/с")
            .arg(formatDuration(elapsed), eta, rate > 0.0 ? QString::number(rate, 'f', 1) : "—"));
    }
    void addFinding(const QJsonObject &item) {
        QStringList reasons;
        for (const QJsonValue &reason : item.value("reasons").toArray()) reasons << reason.toString();
        const int row = results->rowCount();
        results->insertRow(row);
        const QString status = item.value("status").toString();
        const QStringList cells{
            status, item.value("category").toString(),
            QString::number(item.value("score").toInt()) + "/100",
            item.value("path").toString(), item.value("sha256").toString(),
            reasons.join("; ")
        };
        for (int column = 0; column < cells.size(); ++column) {
            auto *cell = new QTableWidgetItem(cells[column]);
            if (column == 0 && (status == "DANGEROUS" || status == "THREAT_TEST"))
                cell->setForeground(QColor("#b42318"));
            else if (column == 0 && status == "SUSPICIOUS")
                cell->setForeground(QColor("#9a6700"));
            results->setItem(row, column, cell);
        }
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
            summary->setText(QString("%1 / %2 · пропущено %3")
                .arg(latestScanned).arg(latestTotal).arg(latestSkipped));
            updateEta();
            return;
        }
        if (type != "report") return;
        latestScanned = object.value("scanned").toInt();
        latestSkipped = object.value("skipped").toInt();
        const QJsonArray findings = object.value("findings").toArray();
        summary->setText(QString("Перевірено %1 · позначено %2 · пропущено %3")
            .arg(latestScanned).arg(object.value("flagged").toInt()).arg(latestSkipped));
        progress->setRange(0, 1);
        progress->setValue(1);
        etaLabel->setText("Завершено за " + formatDuration(scanClock.elapsed() / 1000.0));
        results->setRowCount(0);
        for (const QJsonValue &value : findings) addFinding(value.toObject());
    }
    void readScanOutput() {
        if (!scanProcess) return;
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
        setScanButtons(true);
        stateLabel->setText("Готово");
        scanProcess->deleteLater();
        scanProcess = nullptr;
        if (exitStatus != QProcess::NormalExit || exitCode != 0) {
            stateLabel->setText("Помилка перевірки");
            QMessageBox::warning(this, "Klewi", "Не вдалося завершити перевірку. Перевір шлях і права доступу.");
        }
    }
    void startScan(const QStringList &arguments, const QString &scope) {
        const QString engine = enginePath();
        if (engine.isEmpty() || !QFileInfo::exists(engine)) {
            QMessageBox::critical(this, "Klewi", "Не знайдено klewi-engine.exe поруч із програмою.");
            return;
        }
        if (scanProcess) return;
        currentScope = scope;
        results->setRowCount(0);
        latestScanned = latestTotal = latestSkipped = 0;
        outputBuffer.clear();
        progress->setRange(0, 0);
        summary->setText("Підготовка…");
        etaLabel->setText("Оцінка часу з'явиться після підрахунку об'єктів.");
        stateLabel->setText("Перевірка: " + scope);
        setScanButtons(false);
        scanClock.start();
        scanProcess = new QProcess(this);
        connect(scanProcess, &QProcess::readyReadStandardOutput, this, [this] { readScanOutput(); });
        connect(scanProcess, &QProcess::readyReadStandardError, this, [this] {
            const QString error = QString::fromUtf8(scanProcess->readAllStandardError()).trimmed();
            if (!error.isEmpty()) stateLabel->setText(error);
        });
        connect(scanProcess, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, [this](int code, QProcess::ExitStatus status) { finishScan(code, status); });
        scanProcess->start(engine, arguments);
        etaTimer->start(500);
    }
    void scanFile() {
        const QString selected = QFileDialog::getOpenFileName(this, "Вибрати файл");
        if (!selected.isEmpty()) {
            targetEdit->setText(selected);
            startScan({selected}, "файлу");
        }
    }
    void scanFolder() {
        const QString selected = QFileDialog::getExistingDirectory(this, "Вибрати папку");
        if (!selected.isEmpty()) {
            targetEdit->setText(selected);
            startScan({selected}, "папки");
        }
    }
    void scanProcesses() {
        startScan({"--processes"}, "процесів");
    }
    void stopScan() {
        if (scanProcess && scanProcess->state() != QProcess::NotRunning) {
            stateLabel->setText("Зупинка…");
            scanProcess->terminate();
            QTimer::singleShot(2000, this, [this] {
                if (scanProcess && scanProcess->state() != QProcess::NotRunning)
                    scanProcess->kill();
            });
        }
    }
    void createCanary() {
        const QString tool = canaryPath(), dir = canaryDirectory->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || dir.isEmpty()) {
            QMessageBox::warning(this, "Canary Wallet", "Вкажи папку та перевір наявність klewi-canary.exe.");
            return;
        }
        QProcess process;
        process.start(tool, {"create", dir});
        if (!process.waitForStarted(5000) || !process.waitForFinished(10000) || process.exitCode() != 0) {
            QMessageBox::warning(this, "Canary Wallet", QString::fromUtf8(process.readAllStandardError()));
            return;
        }
        canaryFile->setText(QDir(dir).filePath("wallet.dat"));
        canaryStatus->setText("Тестовий файл створено. Ключів і коштів немає.");
    }
    void startCanaryWatch() {
        const QString tool = canaryPath(), file = canaryFile->text().trimmed();
        if (tool.isEmpty() || !QFileInfo::exists(tool) || !QFileInfo::exists(file)) {
            QMessageBox::warning(this, "Canary Wallet", "Спочатку створи або вибери тестовий wallet.dat.");
            return;
        }
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) return;
        canaryProcess = new QProcess(this);
        connect(canaryProcess, &QProcess::readyReadStandardOutput, this, [this] {
            const QString out = QString::fromUtf8(canaryProcess->readAllStandardOutput()).trimmed();
            if (out.contains("CANARY_TRIGGERED"))
                canaryStatus->setText("Спрацював маркер. Перевір klewi-canary-events.jsonl.");
            else if (out.contains("WATCHING"))
                canaryStatus->setText("Контроль змін і видалення. Просте читання не фіксується.");
        });
        connect(canaryProcess, &QProcess::readyReadStandardError, this, [this] {
            canaryStatus->setText(QString::fromUtf8(canaryProcess->readAllStandardError()).trimmed());
        });
        canaryProcess->start(tool, {"watch", file});
        if (!canaryProcess->waitForStarted(5000)) {
            canaryStatus->setText("Не вдалося запустити монітор.");
            return;
        }
        canaryStatus->setText("Запуск монітора…");
    }
    void stopCanaryWatch() {
        if (canaryProcess && canaryProcess->state() != QProcess::NotRunning) {
            canaryProcess->terminate();
            if (!canaryProcess->waitForFinished(2000)) canaryProcess->kill();
        }
        if (canaryStatus) canaryStatus->setText("Монітор зупинено.");
    }
    void setupTray() {
        tray = new QSystemTrayIcon(this);
        tray->setIcon(style()->standardIcon(QStyle::SP_ComputerIcon));
        tray->setToolTip("Klewi Antivirus");
        auto *menu = new QMenu(this);
        auto *openAction = menu->addAction("Відкрити Klewi");
        connect(openAction, &QAction::triggered, this, [this] {
            showNormal(); raise(); activateWindow();
        });
        tray->setContextMenu(menu);
        connect(tray, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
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
            event->ignore();
            return;
        }
        event->ignore();
        QMessageBox::information(this, "Klewi",
            "Системний трей недоступний. Програма залишиться відкритою.");
    }
public:
    MainWindow() {
        setWindowTitle("Klewi Antivirus");
        resize(1180, 720);
        auto *central = new QWidget(this);
        auto *layout = new QVBoxLayout(central);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(10);

        auto *top = new QHBoxLayout();
        auto *heading = new QLabel("Klewi");
        QFont headingFont = heading->font();
        headingFont.setPointSize(18);
        headingFont.setBold(true);
        heading->setFont(headingFont);
        auto *version = new QLabel("ANTIVIRUS  /  WINDOWS");
        version->setStyleSheet("color:#87909b;font-size:10px;letter-spacing:1px;");
        top->addWidget(heading);
        top->addSpacing(8);
        top->addWidget(version);
        top->addStretch(1);
        stateLabel = new QLabel("Готово");
        top->addWidget(stateLabel);

        auto *tabs = new QTabWidget(this);
        auto *scanTab = new QWidget();
        auto *scanLayout = new QVBoxLayout(scanTab);
        scanLayout->setContentsMargins(10, 12, 10, 10);
        auto *modeRow = new QHBoxLayout();
        fileButton = new QPushButton("Перевірити файл");
        folderButton = new QPushButton("Перевірити папку");
        processButton = new QPushButton("Перевірити процеси");
        stopButton = new QPushButton("Зупинити");
        stopButton->setEnabled(false);
        connect(fileButton, &QPushButton::clicked, this, [this] { scanFile(); });
        connect(folderButton, &QPushButton::clicked, this, [this] { scanFolder(); });
        connect(processButton, &QPushButton::clicked, this, [this] { scanProcesses(); });
        connect(stopButton, &QPushButton::clicked, this, [this] { stopScan(); });
        modeRow->addWidget(fileButton);
        modeRow->addWidget(folderButton);
        modeRow->addWidget(processButton);
        modeRow->addStretch(1);
        modeRow->addWidget(stopButton);

        targetEdit = new QLineEdit();
        targetEdit->setReadOnly(true);
        targetEdit->setPlaceholderText("Вибраний шлях до файлу або папки");
        summary = new QLabel("Перевірка ще не запускалась.");
        progress = new QProgressBar();
        progress->setTextVisible(false);
        progress->setFixedHeight(5);
        etaLabel = new QLabel("Орієнтовний час буде показано під час перевірки.");
        results = new QTableWidget(0, 6);
        results->setHorizontalHeaderLabels({"Статус", "Категорія", "Ризик", "Файл / процес", "SHA-256", "Причина"});
        results->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
        results->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        results->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
        results->setSelectionBehavior(QAbstractItemView::SelectRows);
        results->setEditTriggers(QAbstractItemView::NoEditTriggers);
        results->setAlternatingRowColors(true);
        results->verticalHeader()->setVisible(false);
        scanLayout->addLayout(modeRow);
        scanLayout->addWidget(targetEdit);
        scanLayout->addWidget(summary);
        scanLayout->addWidget(progress);
        scanLayout->addWidget(etaLabel);
        scanLayout->addWidget(results, 1);
        tabs->addTab(scanTab, "Перевірка");

        auto *canaryTab = new QWidget();
        auto *canaryLayout = new QVBoxLayout(canaryTab);
        auto *info = new QLabel("Тестовий wallet.dat без ключів і коштів. Монітор фіксує зміну або видалення, але не звичайне читання.");
        info->setWordWrap(true);
        canaryDirectory = new QLineEdit();
        canaryDirectory->setPlaceholderText("Папка для тестового файлу");
        auto *choose = new QPushButton("Огляд");
        connect(choose, &QPushButton::clicked, this, [this] {
            const QString dir = QFileDialog::getExistingDirectory(this, "Вибрати папку");
            if (!dir.isEmpty()) canaryDirectory->setText(dir);
        });
        auto *dirRow = new QHBoxLayout();
        dirRow->addWidget(canaryDirectory, 1);
        dirRow->addWidget(choose);
        auto *create = new QPushButton("Створити тестовий wallet.dat");
        connect(create, &QPushButton::clicked, this, [this] { createCanary(); });
        canaryFile = new QLineEdit();
        canaryFile->setPlaceholderText("Шлях до тестового wallet.dat");
        auto *watch = new QPushButton("Стежити");
        auto *stopWatch = new QPushButton("Зупинити");
        connect(watch, &QPushButton::clicked, this, [this] { startCanaryWatch(); });
        connect(stopWatch, &QPushButton::clicked, this, [this] { stopCanaryWatch(); });
        auto *watchRow = new QHBoxLayout();
        watchRow->addWidget(watch);
        watchRow->addWidget(stopWatch);
        canaryStatus = new QLabel("Монітор не запущено.");
        canaryStatus->setWordWrap(true);
        canaryLayout->addWidget(info);
        canaryLayout->addLayout(dirRow);
        canaryLayout->addWidget(create);
        canaryLayout->addWidget(canaryFile);
        canaryLayout->addLayout(watchRow);
        canaryLayout->addWidget(canaryStatus);
        canaryLayout->addStretch(1);
        tabs->addTab(canaryTab, "Canary");

        layout->addLayout(top);
        layout->addWidget(tabs, 1);
        setCentralWidget(central);
        etaTimer = new QTimer(this);
        connect(etaTimer, &QTimer::timeout, this, [this] { updateEta(); });
        setupTray();

        setStyleSheet(
            "QMainWindow,QWidget{background:#171a1f;color:#e3e6ea;}"
            "QLineEdit,QTableWidget{background:#1e232a;border:1px solid #343b45;padding:6px;}"
            "QPushButton{background:#292f38;border:1px solid #3a424d;border-radius:3px;padding:8px 12px;color:#e3e6ea;}"
            "QPushButton:hover{background:#343c47;}"
            "QPushButton:disabled{color:#707984;background:#242930;}"
            "QHeaderView::section{background:#252b33;padding:7px;border:0;color:#aeb6c0;}"
            "QTableWidget{gridline-color:#303741;alternate-background-color:#20262e;}"
            "QTabWidget::pane{border:1px solid #343b45;}"
            "QTabBar::tab{background:#222830;padding:8px 14px;margin-right:2px;}"
            "QTabBar::tab:selected{background:#343c47;}"
            "QProgressBar{background:#282e36;border:0;}"
            "QProgressBar::chunk{background:#8ca6bd;}"
        );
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
